package main

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/yersisaul/iaframe-licd/internal/agente"
	"github.com/yersisaul/iaframe-licd/internal/emisor"
)

var noArchivo = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// raicesEK muestra la cadena de certificados de cada EK del TPM (EK → intermedias → raíz del fabricante) y guarda en `salida`
// la raíz del fabricante en PEM, lista para copiarla a licence-generator/raices_ek/ tras comprobar su huella.
// Las intermedias no hace falta copiarlas: el agente las manda en la solicitud (las de la NV del TPM) y licd-emisor descarga
// el resto por AIA, igual que aquí.
func raicesEK(a *agente.Agente, salida string) error {
	eks, cadenaTPM, err := a.EKs()
	if err != nil {
		return err
	}
	if len(eks) == 0 {
		return fmt.Errorf("el TPM no tiene EK")
	}
	fmt.Printf("Certificados intermedios en la NV del TPM: %d\n", len(cadenaTPM))
	raices := map[string]emisor.Eslabon{}
	rsaCompleta := false
	for i, ek := range eks {
		esRSA := false
		if pub, err := x509.ParsePKIXPublicKey(ek.PublicoDER); err == nil {
			_, esRSA = pub.(*rsa.PublicKey)
		}
		if !esRSA {
			continue // La licencia v2 usa la EK RSA: las ECC no se validan
		}
		fmt.Printf("\n== EK %d (RSA, la que se valida para la licencia v2)\n", i+1)
		cadena, errCadena := emisor.CadenaEK(ek, cadenaTPM, nil)
		for n, e := range cadena {
			rol := "intermedia"
			switch {
			case n == 0:
				rol = "EK"
			case e.Autofirmado:
				rol = "RAÍZ"
			}
			sujeto := e.Cert.Subject.String()
			if sujeto == "" {
				sujeto = "(sin sujeto)"
			}
			fmt.Printf("  %d. [%s] %s\n", n+1, rol, sujeto)
			fmt.Printf("     emisor:  %s\n", e.Cert.Issuer)
			fmt.Printf("     origen:  %s\n", e.Origen)
			if e.Autofirmado {
				fmt.Printf("     SHA-256: %s\n", e.Huella)
				raices[e.Huella] = e
			}
		}
		if errCadena != nil {
			fmt.Printf("  ! cadena incompleta: %v\n", errCadena)
			continue
		}
		// Misma verificación que hace licd-emisor, con esta raíz como única permitida
		pool, inter := x509.NewCertPool(), x509.NewCertPool()
		pool.AddCert(cadena[len(cadena)-1].Cert)
		var certs []*x509.Certificate
		for _, e := range cadena {
			certs = append(certs, e.Cert)
		}
		for _, e := range cadena[1 : len(cadena)-1] {
			inter.AddCert(e.Cert)
		}
		_, err := cadena[0].Cert.Verify(x509.VerifyOptions{Roots: pool, Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}, CurrentTime: emisor.MomentoVerificacion(certs)})
		if err != nil {
			fmt.Printf("  ! la cadena no verifica: %v\n", err)
			continue
		}
		fmt.Println("  ✓ cadena verificada: con esta raíz en raices_ek/, licd-emisor acepta la EK de este equipo")
		rsaCompleta = true
	}
	if len(raices) > 0 {
		if err := os.MkdirAll(salida, 0o755); err != nil {
			return err
		}
	}
	for _, e := range raices {
		cn := strings.Trim(noArchivo.ReplaceAllString(e.Cert.Subject.CommonName+"_"+strings.Join(e.Cert.Subject.OrganizationalUnit, "_"), "_"), "_")
		ruta := filepath.Join(salida, cn+".crt")
		if err := os.WriteFile(ruta, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: e.Cert.Raw}), 0o644); err != nil {
			return err
		}
		fmt.Printf("\nRaíz guardada: %s\n  SHA-256: %s\n", ruta, e.Huella)
	}
	if !rsaCompleta {
		return fmt.Errorf("la cadena de la EK RSA no llegó a una raíz verificable: consiga la raíz del último emisor en la web del fabricante")
	}
	fmt.Println("\nCompruebe que la huella SHA-256 de la raíz coincide con la que publica el fabricante y copie el .crt a")
	fmt.Println("licence-generator/raices_ek/. Basta una vez por fabricante (todos los equipos con esa raíz quedan cubiertos).")
	return nil
}
