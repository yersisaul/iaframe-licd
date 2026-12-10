// licd-emisor: herramienta del fabricante (la usa licence-generator). Lee una solicitud de licencia (el JSON completo que
// publica el host, o solo su bloque "tpm"), valida la EK y la AK y escribe en la salida estándar el bloque "tpm" de la
// licencia v2 en JSON.
//
//	licd-emisor --solicitud solicitud_licencia.json --raices raices_ek/ [--gracia-dias 7]
//	licd-emisor --solicitud solicitud_licencia.json --sin-validar-ek        # Solo pruebas con TPM simulado
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/yersisaul/iaframe-licd/internal/emisor"
	"github.com/yersisaul/iaframe-licd/internal/protocolo"
)

var version = "dev"

func main() {
	solicitud := flag.String("solicitud", "", "solicitud de licencia (JSON)")
	raices := flag.String("raices", "", "carpeta con los certificados raíz/intermedios de los fabricantes de TPM permitidos")
	sinValidar := flag.Bool("sin-validar-ek", false, "no validar la EK (solo pruebas: la licencia queda con ek_validado=false)")
	gracia := flag.Int("gracia-dias", 7, "margen sobre la vigencia medido con el reloj del TPM")
	verVersion := flag.Bool("version", false, "muestra la versión")
	flag.Parse()
	if *verVersion {
		fmt.Println(version)
		return
	}
	if *solicitud == "" {
		salir("falta --solicitud")
	}
	datos, err := os.ReadFile(*solicitud)
	if err != nil {
		salir(err.Error())
	}
	var envoltorio struct {
		TPM *protocolo.SolicitudTPM `json:"tpm"`
	}
	var s protocolo.SolicitudTPM
	if err := json.Unmarshal(datos, &envoltorio); err == nil && envoltorio.TPM != nil {
		s = *envoltorio.TPM
	} else if err := json.Unmarshal(datos, &s); err != nil || len(s.EKs) == 0 {
		salir("la solicitud no trae bloque tpm: el host no tiene el agente iaframe-licd o su equipo no tiene TPM")
	}
	e, err := emisor.Emitir(s, emisor.Opciones{DirRaices: *raices, SinValidarEK: *sinValidar, Gracia: time.Duration(*gracia) * 24 * time.Hour})
	if err != nil {
		salir(err.Error())
	}
	salida, _ := json.MarshalIndent(e, "", "  ")
	fmt.Println(string(salida))
}

func salir(mensaje string) {
	fmt.Fprintln(os.Stderr, "licd-emisor: "+mensaje)
	os.Exit(1)
}
