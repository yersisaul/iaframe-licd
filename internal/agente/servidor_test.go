package agente

import (
	"context"
	"encoding/json"
	"net"
	"path/filepath"
	"testing"

	"github.com/yersisaul/iaframe-licd/internal/protocolo"
)

func TestEscucharSoloLoopback(t *testing.T) {
	for _, d := range []string{"tcp:0.0.0.0:0", "tcp:192.168.1.10:0", "tcp:[::]:0", "sin-tipo", "udp:127.0.0.1:0"} {
		if ln, err := Escuchar(d); err == nil {
			ln.Close()
			t.Errorf("Escuchar(%q) se aceptó", d)
		}
	}
	ln, err := Escuchar("tcp:127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln.Close()
}

func TestServidorUnixPeticionesBasicas(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "agent.sock")
	ln, err := Escuchar("unix:" + sock)
	if err != nil {
		t.Fatal(err)
	}
	a := Nuevo(Config{
		DirEstado: t.TempDir(),
		AbrirTPM:  nil,
		Hardware: func() protocolo.Hardware {
			return protocolo.Hardware{BoardSerial: "b", MachineID: "m", MAC: "unknown_mac"}
		},
	})
	ctx, cancelar := context.WithCancel(context.Background())
	defer cancelar()
	go Servir(ctx, ln, a, "test")

	llamar := func(p protocolo.Peticion) protocolo.Respuesta {
		c, err := net.Dial("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = json.NewEncoder(c).Encode(p)
		var r protocolo.Respuesta
		if err := json.NewDecoder(c).Decode(&r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := llamar(protocolo.Peticion{Op: protocolo.OpHardware}); !r.OK || r.Hardware == nil || r.Hardware.BoardSerial != "b" {
		t.Fatalf("hardware: %+v", r)
	}
	if r := llamar(protocolo.Peticion{Op: "nada"}); r.OK || r.Codigo != protocolo.CodigoOpDesconocida {
		t.Fatalf("op desconocida: %+v", r)
	}
	if r := llamar(protocolo.Peticion{Op: protocolo.OpPrueba, Cliente: "x", Nonce: []byte("corto")}); r.OK || r.Codigo != protocolo.CodigoPeticion {
		t.Fatalf("nonce corto: %+v", r)
	}
}
