package hw

import "testing"

func TestElegirMACComoPsutil(t *testing.T) {
	casos := []struct {
		nombre string
		ifaces []interfaz
		quiere string
	}{
		{"sin interfaces", nil, "unknown_mac"},
		{"vetadas por nombre", []interfaz{{"vEthernet (WSL)", true, "AA-BB-CC-00-00-01"}, {"Docker", true, "AA-BB-CC-00-00-02"}}, "unknown_mac"},
		{"activa antes que inactiva", []interfaz{{"Ethernet 2", false, "00-00-00-00-00-01"}, {"Wi-Fi", true, "FF-00-00-00-00-01"}}, "ff-00-00-00-00-01"},
		{"orden por MAC entre activas", []interfaz{{"B", true, "BB-00-00-00-00-00"}, {"A", true, "AA-00-00-00-00-00"}}, "aa-00-00-00-00-00"},
		// Con guiones los prefijos "00:00:00" de Python no aplican: se conserva el mismo comportamiento
		{"prefijo nulo con guiones no se descarta", []interfaz{{"Ethernet", true, "00-00-00-00-00-01"}}, "00-00-00-00-00-01"},
		{"prefijo nulo con dos puntos se descarta", []interfaz{{"eth0", true, "00:00:00:00:00:01"}}, "unknown_mac"},
	}
	for _, c := range casos {
		if got := elegirMAC(c.ifaces); got != c.quiere {
			t.Errorf("%s: elegirMAC = %q, quiere %q", c.nombre, got, c.quiere)
		}
	}
}
