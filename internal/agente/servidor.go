package agente

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"github.com/yersisaul/iaframe-licd/internal/protocolo"
)

const (
	tamanoMaxPeticion = 64 << 10
	plazoConexion     = 30 * time.Second // ActivateCredential y Quote tardan hasta unos segundos en TPM lentos
)

// Escuchar abre la dirección del agente: "unix:/ruta.sock" o "tcp:127.0.0.1:puerto". Solo admite TCP en loopback: el
// agente no se publica en la red (exponerlo facilitaría usar el TPM de este equipo desde otro).
func Escuchar(direccion string) (net.Listener, error) {
	tipo, dir, ok := strings.Cut(direccion, ":")
	if !ok {
		return nil, fmt.Errorf("dirección sin tipo: %q (unix:/ruta o tcp:127.0.0.1:puerto)", direccion)
	}
	switch tipo {
	case "unix":
		_ = os.Remove(dir) // Socket de una ejecución anterior
		ln, err := net.Listen("unix", dir)
		if err != nil {
			return nil, err
		}
		_ = os.Chmod(dir, 0o666) // El motor corre con otro usuario; la carpeta del socket solo se monta en su contenedor
		return ln, nil
	case "tcp":
		host, _, err := net.SplitHostPort(dir)
		if err != nil {
			return nil, err
		}
		if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
			return nil, fmt.Errorf("el agente solo escucha en loopback (127.0.0.1 o ::1), no en %q", host)
		}
		return net.Listen("tcp", dir)
	}
	return nil, fmt.Errorf("tipo de dirección no admitido: %q", tipo)
}

// Servir atiende conexiones hasta que ctx se cancela. Una petición JSON y una respuesta JSON por conexión.
func Servir(ctx context.Context, ln net.Listener, a *Agente, version string) error {
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		go atender(c, a, version)
	}
}

func atender(c net.Conn, a *Agente, version string) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(plazoConexion))
	var p protocolo.Peticion
	if err := json.NewDecoder(io.LimitReader(c, tamanoMaxPeticion)).Decode(&p); err != nil {
		_ = json.NewEncoder(c).Encode(protocolo.Fallo(protocolo.CodigoPeticion, "petición ilegible"))
		return
	}
	_ = json.NewEncoder(c).Encode(Despachar(a, p, version))
}

// Despachar ejecuta una petición. Separado de la conexión para los tests.
func Despachar(a *Agente, p protocolo.Peticion, version string) protocolo.Respuesta {
	switch p.Op {
	case protocolo.OpEstado:
		tpm, ak := a.Estado()
		return protocolo.Respuesta{OK: true, Version: version, TieneTPM: tpm, TieneAK: ak}
	case protocolo.OpHardware:
		h := a.Hardware()
		return protocolo.Respuesta{OK: true, Version: version, Hardware: &h}
	case protocolo.OpSolicitud:
		s, err := a.Solicitud()
		if err != nil {
			return respuestaError(err)
		}
		h := a.Hardware()
		return protocolo.Respuesta{OK: true, Version: version, TPM: s, Hardware: &h}
	case protocolo.OpPrueba:
		cita, secreto, err := a.Prueba(p.Cliente, p.Nonce, p.Credencial)
		if err != nil {
			return respuestaError(err)
		}
		h := a.Hardware()
		return protocolo.Respuesta{OK: true, Version: version, Cita: cita, Secreto: secreto, LeaseTTLS: int(LeaseTTL.Seconds()), Hardware: &h}
	case protocolo.OpLiberar:
		a.Liberar(p.Cliente)
		return protocolo.Respuesta{OK: true}
	}
	return protocolo.Fallo(protocolo.CodigoOpDesconocida, "operación desconocida: "+p.Op)
}

func respuestaError(err error) protocolo.Respuesta {
	var ea *ErrorAgente
	if errors.As(err, &ea) {
		r := protocolo.Fallo(ea.Codigo, ea.Mensaje)
		r.ReintentarS = ea.ReintentarS
		return r
	}
	return protocolo.Fallo(protocolo.CodigoInterno, err.Error())
}
