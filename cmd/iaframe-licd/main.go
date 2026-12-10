// iaframe-licd: agente de licencia de IaFrame. Corre en nativo en el equipo (servicio de Windows, unidad systemd o contenedor
// con /dev/tpmrm0) y responde al motor de IaFrame con citas del TPM que demuestran que la licencia está en este equipo.
//
//	iaframe-licd servir      [--escuchar unix:/run/iaframe-licd/agent.sock] [--estado /var/lib/iaframe-licd]
//	iaframe-licd estado      Comprueba el TPM y la AK y muestra el hardware (sin servidor)
//	iaframe-licd raices-ek   [--salida raices_ek] Cadena de certificados de la EK: qué raíz va en licence-generator/raices_ek/
//	iaframe-licd version
//	iaframe-licd instalar    (Windows) Registra el servicio "IaFrameLicd" con arranque automático y reinicio tras fallo
//	iaframe-licd desinstalar (Windows)
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/google/go-attestation/attest"

	"github.com/yersisaul/iaframe-licd/internal/agente"
	"github.com/yersisaul/iaframe-licd/internal/hw"
)

// version se fija al compilar: -ldflags "-X main.version=1.2.3"
var version = "dev"

func main() {
	if esServicioWindows() { // El administrador de servicios de Windows lo arranca sin argumentos
		ejecutarServicioWindows()
		return
	}
	orden := "servir"
	args := os.Args[1:]
	if len(args) > 0 && args[0] != "" && args[0][0] != '-' {
		orden, args = args[0], args[1:]
	}
	fs := flag.NewFlagSet(orden, flag.ExitOnError)
	escuchar := fs.String("escuchar", direccionPorDefecto, "unix:/ruta.sock o tcp:127.0.0.1:puerto (solo loopback)")
	estado := fs.String("estado", dirEstadoPorDefecto, "carpeta de estado (AK del TPM)")
	salida := fs.String("salida", "raices_ek", "raices-ek: carpeta donde se guardan la raíz y las intermedias")
	_ = fs.Parse(args)

	switch orden {
	case "servir":
		ctx, cancelar := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancelar()
		if err := servir(ctx, *escuchar, *estado); err != nil {
			log.Fatalf("[licd] %v", err)
		}
	case "estado":
		a := nuevoAgente(*estado)
		defer a.Cerrar()
		tpm, ak := a.Estado()
		datos := map[string]any{"version": version, "tiene_tpm": tpm, "tiene_ak": ak, "hardware": a.Hardware()}
		if tpm && !ak && notaAK != "" {
			datos["nota_ak"] = notaAK
		}
		if tpm { // Fabricante y emisor de la EK: qué raíz hace falta en licence-generator/raices_ek/
			if inv, err := a.Inventario(); err == nil {
				datos["tpm"] = inv
			} else {
				datos["tpm_error"] = err.Error()
			}
		}
		salida, _ := json.MarshalIndent(datos, "", "  ")
		fmt.Println(string(salida))
		if !tpm {
			os.Exit(1)
		}
	case "raices-ek":
		a := nuevoAgente(*estado)
		defer a.Cerrar()
		if err := raicesEK(a, *salida); err != nil {
			log.Fatalf("[licd] %v", err)
		}
	case "version":
		fmt.Println(version)
	case "instalar":
		if err := instalarServicio(*escuchar, *estado); err != nil {
			log.Fatalf("[licd] %v", err)
		}
	case "desinstalar":
		if err := desinstalarServicio(); err != nil {
			log.Fatalf("[licd] %v", err)
		}
	default:
		fmt.Fprintf(os.Stderr, "orden desconocida: %s (servir, estado, raices-ek, version, instalar, desinstalar)\n", orden)
		os.Exit(2)
	}
}

func nuevoAgente(dirEstado string) *agente.Agente {
	return agente.Nuevo(agente.Config{
		DirEstado:     dirEstado,
		AbrirTPM:      func() (*attest.TPM, error) { return attest.OpenTPM(&attest.OpenConfig{}) },
		AbrirTPMCrudo: abrirTPMCrudo,
		Hardware:      hw.Leer,
		Ahora:         time.Now,
		Registro:      log.Printf,
	})
}

func servir(ctx context.Context, direccion, dirEstado string) error {
	a := nuevoAgente(dirEstado)
	defer a.Cerrar()
	if tpm, ak := a.Estado(); !tpm {
		log.Printf("[licd] AVISO: no se pudo abrir el TPM; el motor de IaFrame no podrá validar licencias v2")
	} else {
		log.Printf("[licd] TPM disponible (AK: %v)", ak)
	}
	ln, err := agente.Escuchar(direccion)
	if err != nil {
		return err
	}
	log.Printf("[licd] %s escuchando en %s", version, direccion)
	return agente.Servir(ctx, ln, a, version)
}
