// Package hw lee en nativo los componentes de la huella heredada con la misma semántica (y los mismos defectos) que
// utils/hardware_fingerprint.py de IaFrame, para que el fingerprint del host (su identidad en IaFrameCore) no cambie al
// pasar al agente. Con licencias v2 estos valores son solo identidad e información: la licencia la ata el TPM.
package hw

import (
	"net"
	"sort"
	"strings"

	"github.com/yersisaul/iaframe-licd/internal/protocolo"
)

var palabrasVetadas = []string{"virtual", "vpn", "docker", "vbox", "vmware", "wsl", "tunnel", "loopback", "teredo"}

// Leer devuelve los tres componentes. Nunca falla: un componente ilegible vale "unknown_*" como en Python.
func Leer() protocolo.Hardware {
	return protocolo.Hardware{BoardSerial: serialPlaca(), MachineID: idMaquina(), MAC: macPrincipal()}
}

type interfaz struct {
	nombre string
	activa bool
	mac    string // Ya en el formato de psutil de la plataforma
}

// elegirMAC replica get_mac_principal: descarta nombres vetados y prefijos nulos, activas primero y después por MAC.
func elegirMAC(interfaces []interfaz) string {
	type candidata struct {
		activa bool
		mac    string
	}
	var validas []candidata
	for _, i := range interfaces {
		nombre := strings.ToLower(i.nombre)
		vetada := false
		for _, p := range palabrasVetadas {
			if strings.Contains(nombre, p) {
				vetada = true
				break
			}
		}
		if vetada || i.mac == "" {
			continue
		}
		if strings.HasPrefix(i.mac, "00:00:00") || strings.HasPrefix(i.mac, "02:00:00") || strings.HasPrefix(i.mac, "unknown") {
			continue
		}
		validas = append(validas, candidata{i.activa, strings.ToLower(i.mac)})
	}
	if len(validas) == 0 {
		return "unknown_mac"
	}
	sort.Slice(validas, func(a, b int) bool {
		if validas[a].activa != validas[b].activa {
			return validas[a].activa // (not is_up) ordena False (activas) primero
		}
		return validas[a].mac < validas[b].mac
	})
	return validas[0].mac
}

func interfacesDelSistema(formato func(net.HardwareAddr) string) []interfaz {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []interfaz
	for _, i := range ifaces {
		if len(i.HardwareAddr) == 0 {
			continue
		}
		out = append(out, interfaz{nombre: i.Name, activa: i.Flags&net.FlagUp != 0, mac: formato(i.HardwareAddr)})
	}
	return out
}

func serialValido(s string, invalidos []string) bool {
	if s == "" {
		return false
	}
	l := strings.ToLower(s)
	for _, inv := range invalidos {
		if l == inv {
			return false
		}
	}
	return true
}
