//go:build windows

package hw

import (
	"fmt"
	"net"
	"strings"

	"github.com/yusufpapurcu/wmi"
	"golang.org/x/sys/windows/registry"
)

var invalidosWindows = []string{"none", "default string", "to be filled by o.e.m.", "0"}

type win32Serial struct {
	SerialNumber string
}

func consultarSerial(clase string) string {
	var filas []win32Serial
	if err := wmi.Query("SELECT SerialNumber FROM "+clase, &filas); err != nil || len(filas) == 0 {
		return ""
	}
	return strings.TrimSpace(filas[0].SerialNumber)
}

// serialPlaca replica (Get-CimInstance Win32_Bios).SerialNumber con Win32_BaseBoard como alternativa, pero por WMI directo:
// sin lanzar powershell (que cmd.exe buscaba primero en la carpeta de trabajo).
func serialPlaca() string {
	s := consultarSerial("Win32_BIOS")
	if !serialValido(s, invalidosWindows) {
		s = consultarSerial("Win32_BaseBoard")
	}
	if serialValido(s, invalidosWindows) {
		return strings.ToLower(s)
	}
	return "unknown_board"
}

func idMaquina() string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Cryptography`, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return "unknown_machine_id"
	}
	defer k.Close()
	v, _, err := k.GetStringValue("MachineGuid")
	if err != nil {
		return "unknown_machine_id"
	}
	return strings.ToLower(strings.TrimSpace(v))
}

// macPrincipal: psutil en Windows da la MAC como "AA-BB-CC-DD-EE-FF" (con guiones) y Python la pasa a minúsculas.
func macPrincipal() string {
	return elegirMAC(interfacesDelSistema(func(m net.HardwareAddr) string {
		partes := make([]string, len(m))
		for i, b := range m {
			partes[i] = fmt.Sprintf("%02X", b)
		}
		return strings.Join(partes, "-")
	}))
}
