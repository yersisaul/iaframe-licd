package emisor

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/google/go-attestation/attest"

	"github.com/yersisaul/iaframe-licd/internal/protocolo"
)

// Eslabon es un certificado de la cadena de una EK, del certificado de la propia EK hacia la raíz del fabricante.
type Eslabon struct {
	Cert        *x509.Certificate
	Huella      string // SHA-256 del certificado (DER), en hex: la que se compara con la que publica el fabricante
	Autofirmado bool   // Raíz: es la que va en licence-generator/raices_ek/
	Origen      string // "TPM" (certificado de la EK o NV del TPM) o la URL de la que se descargó
}

// CadenaEK reconstruye la cadena de certificados de una EK: primero con las intermedias que trae el TPM en su NV (Intel PTT, que
// no se pueden descargar) y, cuando no está el emisor, con la URL de AIA del último certificado. Devuelve lo que consiguió
// aunque la cadena quede incompleta (con el error que la cortó).
func CadenaEK(ek protocolo.EK, cadenaTPM [][]byte, cliente *http.Client) ([]Eslabon, error) {
	if cliente == nil {
		cliente = &http.Client{Timeout: 20 * time.Second}
	}
	der, origen := ek.CertificadoDER, "TPM"
	if len(der) == 0 {
		if ek.CertificadoURL == "" {
			return nil, errors.New("la EK no trae certificado ni URL del fabricante")
		}
		var err error
		if der, err = descargar(cliente, ek.CertificadoURL); err != nil {
			return nil, fmt.Errorf("no se pudo descargar el certificado de la EK de %s: %w", ek.CertificadoURL, err)
		}
		origen = ek.CertificadoURL
	}
	cert, err := attest.ParseEKCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("certificado de la EK ilegible: %w", err)
	}
	limpiarCriticas(cert)
	var delTPM []*x509.Certificate
	for _, d := range cadenaTPM {
		if c, err := x509.ParseCertificate(d); err == nil {
			limpiarCriticas(c)
			delTPM = append(delTPM, c)
		}
	}
	cadena := []Eslabon{eslabon(cert, origen)}
	actual := cert
	for i := 0; i < 8 && !cadena[len(cadena)-1].Autofirmado; i++ {
		if sig := emisorEntre(actual, delTPM); sig != nil {
			cadena = append(cadena, eslabon(sig, "TPM"))
			actual = sig
			continue
		}
		if len(actual.IssuingCertificateURL) == 0 {
			return cadena, fmt.Errorf("falta el certificado de %q: el TPM no lo trae y el de %q no dice dónde descargarlo", actual.Issuer, nombre(actual))
		}
		u := actual.IssuingCertificateURL[0]
		datos, err := descargar(cliente, u)
		if err != nil {
			return cadena, fmt.Errorf("no se pudo descargar el certificado de %q de %s: %w", actual.Issuer, u, err)
		}
		sig, err := parsearCertificado(datos)
		if err != nil {
			return cadena, fmt.Errorf("certificado ilegible en %s: %w", u, err)
		}
		limpiarCriticas(sig)
		cadena = append(cadena, eslabon(sig, u))
		actual = sig
	}
	return cadena, nil
}

// emisorEntre busca entre los certificados del TPM el que firmó c.
func emisorEntre(c *x509.Certificate, candidatos []*x509.Certificate) *x509.Certificate {
	for _, p := range candidatos {
		if bytes.Equal(p.RawSubject, c.RawIssuer) && c.CheckSignatureFrom(p) == nil {
			return p
		}
	}
	return nil
}

func nombre(c *x509.Certificate) string {
	if s := c.Subject.String(); s != "" {
		return s
	}
	return "la EK"
}

func eslabon(c *x509.Certificate, origen string) Eslabon {
	suma := sha256.Sum256(c.Raw)
	return Eslabon{Cert: c, Huella: hex.EncodeToString(suma[:]), Autofirmado: bytes.Equal(c.RawSubject, c.RawIssuer) && c.CheckSignatureFrom(c) == nil, Origen: origen}
}

// MomentoVerificacion es el instante en el que se verifica la cadena de una EK: la caducidad de esos certificados no cambia de
// qué TPM es la llave, y los fabricantes no siempre emiten la EK después que sus intermedias (Intel PTT: la EK puede tener una
// fecha de inicio anterior a la de su emisor). Se usa el último inicio de valididad de la cadena, si cabe en todas.
func MomentoVerificacion(certs []*x509.Certificate) time.Time {
	var t time.Time
	for _, c := range certs {
		if c.NotBefore.After(t) {
			t = c.NotBefore
		}
	}
	return t.Add(time.Minute)
}
