//go:build windows

package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	nombreServicio      = "IaFrameLicd"
	direccionPorDefecto = "tcp:127.0.0.1:47811"
)

var dirEstadoPorDefecto = filepath.Join(os.Getenv("ProgramData"), "IaFrame", "licd")

func esServicioWindows() bool {
	ok, err := svc.IsWindowsService()
	return err == nil && ok
}

type servicio struct{ escuchar, estado string }

func (s *servicio) Execute(args []string, peticiones <-chan svc.ChangeRequest, estado chan<- svc.Status) (bool, uint32) {
	estado <- svc.Status{State: svc.StartPending}
	ctx, cancelar := context.WithCancel(context.Background())
	defer cancelar()
	fin := make(chan error, 1)
	go func() { fin <- servir(ctx, s.escuchar, s.estado) }()
	estado <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case err := <-fin:
			if err != nil {
				log.Printf("[licd] %v", err)
				return true, 1 // Código distinto de 0: Windows aplica la recuperación (reinicio)
			}
			return false, 0
		case p := <-peticiones:
			switch p.Cmd {
			case svc.Interrogate:
				estado <- p.CurrentStatus
			case svc.Stop, svc.Shutdown:
				estado <- svc.Status{State: svc.StopPending}
				cancelar()
				<-fin
				return false, 0
			}
		}
	}
}

func ejecutarServicioWindows() {
	if el, err := eventlog.Open(nombreServicio); err == nil {
		log.SetOutput(registroEventos{el})
	}
	escuchar, estado := direccionPorDefecto, dirEstadoPorDefecto
	for i := 1; i+1 < len(os.Args); i++ { // Argumentos guardados por "instalar"
		switch os.Args[i] {
		case "--escuchar":
			escuchar = os.Args[i+1]
		case "--estado":
			estado = os.Args[i+1]
		}
	}
	if err := svc.Run(nombreServicio, &servicio{escuchar, estado}); err != nil {
		log.Printf("[licd] el servicio terminó con error: %v", err)
	}
}

type registroEventos struct{ el *eventlog.Log }

func (r registroEventos) Write(p []byte) (int, error) {
	return len(p), r.el.Info(1, string(p))
}

func instalarServicio(escuchar, estado string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("se necesita una consola de administrador: %w", err)
	}
	defer m.Disconnect()
	if s, err := m.OpenService(nombreServicio); err == nil {
		s.Close()
		return fmt.Errorf("el servicio %s ya existe: desinstálelo antes", nombreServicio)
	}
	s, err := m.CreateService(nombreServicio, exe, mgr.Config{
		DisplayName: "IaFrame - agente de licencia (TPM)",
		Description: "Demuestra al motor de IaFrame que su licencia está en este equipo mediante el TPM.",
		StartType:   mgr.StartAutomatic,
	}, "--escuchar", escuchar, "--estado", estado)
	if err != nil {
		return err
	}
	defer s.Close()
	_ = s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 60 * time.Second},
	}, 86400)
	_ = eventlog.InstallAsEventCreate(nombreServicio, eventlog.Error|eventlog.Warning|eventlog.Info)
	if err := s.Start(); err != nil {
		return fmt.Errorf("servicio instalado pero no arrancó: %w", err)
	}
	fmt.Printf("Servicio %s instalado y en marcha (%s)\n", nombreServicio, escuchar)
	return nil
}

func desinstalarServicio() error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("se necesita una consola de administrador: %w", err)
	}
	defer m.Disconnect()
	s, err := m.OpenService(nombreServicio)
	if err != nil {
		return fmt.Errorf("el servicio %s no existe", nombreServicio)
	}
	defer s.Close()
	_, _ = s.Control(svc.Stop)
	time.Sleep(2 * time.Second)
	if err := s.Delete(); err != nil {
		return err
	}
	_ = eventlog.Remove(nombreServicio)
	fmt.Printf("Servicio %s desinstalado (la AK sigue en %s)\n", nombreServicio, dirEstadoPorDefecto)
	return nil
}

// notaAK: en Windows la AK es una llave del proveedor PCP de la cuenta que la creó (el servicio IaFrameLicd, LocalSystem).
const notaAK = "En Windows la AK pertenece a la cuenta del servicio IaFrameLicd (LocalSystem): ejecutado desde otra cuenta, " +
	"'estado' no la ve y muestra tiene_ak=false aunque el servicio sí la tenga. Lo que cuenta es lo que ve el servicio: " +
	"si el host publica su solicitud de licencia en el core, la AK está bien."
