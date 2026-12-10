//go:build linux

package hw

import (
	"os"
	"strings"
)

func serialPlaca() string {
	for _, ruta := range []string{"/sys/class/dmi/id/product_uuid", "/sys/class/dmi/id/board_serial"} {
		datos, err := os.ReadFile(ruta)
		if err != nil {
			continue
		}
		s := strings.TrimSpace(string(datos))
		if serialValido(s, []string{"none", "default string", "0"}) {
			return strings.ToLower(s)
		}
	}
	return "unknown_board"
}

func idMaquina() string {
	for _, ruta := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
		if _, err := os.Stat(ruta); err != nil {
			continue
		}
		datos, err := os.ReadFile(ruta)
		if err != nil {
			continue
		}
		return strings.ToLower(strings.TrimSpace(string(datos))) // Como Python: un archivo vacío devuelve ""
	}
	return "unknown_machine_id"
}

// macPrincipal: en Linux psutil informa las MAC con la familia AF_PACKET y utils/hardware_fingerprint.py solo acepta
// "AF_LINK", así que la huella de Linux siempre ha llevado "unknown_mac". Se conserva para no cambiar el fingerprint.
func macPrincipal() string {
	return "unknown_mac"
}
