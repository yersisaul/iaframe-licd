// Package emisor es la parte del fabricante: valida la EK de la solicitud contra los fabricantes de TPM permitidos, comprueba
// la AK y su cita, y genera el desafío (MakeCredential) que solo puede resolver ese TPM. licence-generator lo invoca a través
// de licd-emisor y copia el resultado al bloque "tpm" de la licencia v2, que firma con su llave RSA de siempre.
package emisor

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/go-attestation/attest"

	"github.com/yersisaul/iaframe-licd/internal/protocolo"
	"github.com/yersisaul/iaframe-licd/internal/tpmattest"
)

// GraciaPorDefecto: margen sobre la vigencia medido con el reloj del TPM. Cubre el tiempo entre la solicitud y la emisión
// (el reloj de la licencia empieza en la solicitud) y deja como máximo esta ventaja a quien atrase el reloj del sistema.
const GraciaPorDefecto = 7 * 24 * time.Hour

type Opciones struct {
	DirRaices    string        // Certificados raíz (e intermedios) de los fabricantes de TPM permitidos: .pem, .crt, .cer, .der
	SinValidarEK bool          // Solo pruebas (TPM simulado o swtpm): la licencia queda marcada con ek_validado=false
	Gracia       time.Duration // 0 = GraciaPorDefecto
	ClienteHTTP  *http.Client  // Descarga de certificados de fTPM (Intel/AMD) e intermedios (AIA). nil = 20 s de timeout
	Ahora        func() time.Time
}

// Emision es el bloque "tpm" de la licencia v2.
type Emision struct {
	EKSHA256         string               `json:"ek_sha256"`
	EKValidado       bool                 `json:"ek_validado"`
	EKEmisor         string               `json:"ek_emisor,omitempty"`
	AKPublicoPEM     string               `json:"ak_publico_pem"`
	Credencial       protocolo.Credencial `json:"credencial"`
	SecretoSHA256    string               `json:"secreto_sha256"`
	RelojSolicitudMS uint64               `json:"reloj_solicitud_ms"`
	GraciaMS         uint64               `json:"gracia_ms"`
}

func Emitir(s protocolo.SolicitudTPM, op Opciones) (*Emision, error) {
	if op.Gracia == 0 {
		op.Gracia = GraciaPorDefecto
	}
	if op.ClienteHTTP == nil {
		op.ClienteHTTP = &http.Client{Timeout: 20 * time.Second}
	}
	if op.Ahora == nil {
		op.Ahora = time.Now
	}
	ek, ekPub, err := elegirEK(s.EKs)
	if err != nil {
		return nil, err
	}
	e := &Emision{GraciaMS: uint64(op.Gracia / time.Millisecond)}
	h := sha256.Sum256(ek.PublicoDER)
	e.EKSHA256 = hex.EncodeToString(h[:])

	if !op.SinValidarEK {
		emisorEK, err := validarEK(ek, ekPub, op)
		if err != nil {
			return nil, fmt.Errorf("la EK no es de un TPM físico de un fabricante permitido: %w", err)
		}
		e.EKValidado, e.EKEmisor = true, emisorEK
	}

	params := attest.AttestationParameters{Public: s.AK.Public, CreateData: s.AK.CreateData, CreateAttestation: s.AK.CreateAttestation, CreateSignature: s.AK.CreateSignature}
	akPub, err := attest.ParseAKPublic(s.AK.Public)
	if err != nil {
		return nil, fmt.Errorf("AK ilegible: %w", err)
	}
	// Generate comprueba además que la AK es una llave restringida de firma creada dentro del TPM (CheckAKParameters)
	secreto, cred, err := (&attest.ActivationParameters{EK: ekPub, AK: params}).Generate()
	if err != nil {
		return nil, fmt.Errorf("la AK no es válida para activación: %w", err)
	}
	reloj, err := tpmattest.VerificarCita(akPub.Public, s.Cita.Quote, s.Cita.Firma, tpmattest.NonceSolicitud(s.AK.Public))
	if err != nil {
		return nil, fmt.Errorf("la cita de la solicitud no es válida: %w", err)
	}
	der, err := x509.MarshalPKIXPublicKey(akPub.Public)
	if err != nil {
		return nil, err
	}
	e.AKPublicoPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	e.Credencial = protocolo.Credencial{Credential: cred.Credential, Secret: cred.Secret}
	hs := sha256.Sum256(secreto)
	e.SecretoSHA256 = hex.EncodeToString(hs[:])
	e.RelojSolicitudMS = reloj.ClockMS
	return e, nil
}

// elegirEK prefiere la EK RSA (la que usa por defecto ActivateCredential en el agente).
func elegirEK(eks []protocolo.EK) (protocolo.EK, crypto.PublicKey, error) {
	for _, ek := range eks {
		pub, err := x509.ParsePKIXPublicKey(ek.PublicoDER)
		if err != nil {
			continue
		}
		if _, ok := pub.(*rsa.PublicKey); ok {
			return ek, pub, nil
		}
	}
	return protocolo.EK{}, nil, errors.New("la solicitud no trae una EK RSA")
}

// OIDs que los certificados de EK marcan críticos y crypto/x509 no procesa: SubjectAltName con atributos del TPM y
// subjectDirectoryAttributes. Se ignoran solo para construir la cadena.
var extensionesCriticasTPM = map[string]bool{"2.5.29.17": true, "2.5.29.9": true}

func limpiarCriticas(c *x509.Certificate) {
	var quedan = c.UnhandledCriticalExtensions[:0]
	for _, oid := range c.UnhandledCriticalExtensions {
		if !extensionesCriticasTPM[oid.String()] {
			quedan = append(quedan, oid)
		}
	}
	c.UnhandledCriticalExtensions = quedan
}

func validarEK(ek protocolo.EK, ekPub crypto.PublicKey, op Opciones) (string, error) {
	raices, intermedios, err := cargarCertificados(op.DirRaices)
	if err != nil {
		return "", err
	}
	der := ek.CertificadoDER
	if len(der) == 0 {
		if ek.CertificadoURL == "" {
			return "", errors.New("la EK no trae certificado ni URL del fabricante")
		}
		if der, err = descargar(op.ClienteHTTP, ek.CertificadoURL); err != nil {
			return "", fmt.Errorf("no se pudo descargar el certificado de la EK: %w", err)
		}
	}
	cert, err := attest.ParseEKCertificate(der)
	if err != nil {
		return "", fmt.Errorf("certificado de la EK ilegible: %w", err)
	}
	certPub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok || !certPub.Equal(ekPub) {
		return "", errors.New("el certificado no es de la EK presentada")
	}
	limpiarCriticas(cert)
	// Intermedios por AIA (los fTPM y algunos dTPM no los incluyen)
	actual := cert
	for i := 0; i < 4 && len(actual.IssuingCertificateURL) > 0; i++ {
		datos, err := descargar(op.ClienteHTTP, actual.IssuingCertificateURL[0])
		if err != nil {
			break
		}
		sig, err := parsearCertificado(datos)
		if err != nil {
			break
		}
		limpiarCriticas(sig)
		intermedios.AddCert(sig)
		actual = sig
	}
	_, err = cert.Verify(x509.VerifyOptions{
		Roots: raices, Intermediates: intermedios,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		CurrentTime: cert.NotBefore.Add(time.Minute), // La caducidad de un certificado de EK no cambia de qué TPM es la llave
	})
	if err != nil {
		return "", fmt.Errorf("la cadena no llega a una raíz permitida: %w", err)
	}
	return cert.Issuer.String(), nil
}

func cargarCertificados(dir string) (*x509.CertPool, *x509.CertPool, error) {
	raices, intermedios := x509.NewCertPool(), x509.NewCertPool()
	if dir == "" {
		return nil, nil, errors.New("falta la carpeta de raíces de fabricantes de TPM (--raices)")
	}
	entradas, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, err
	}
	n := 0
	for _, e := range entradas {
		ext := strings.ToLower(filepath.Ext(e.Name()))
		if e.IsDir() || (ext != ".pem" && ext != ".crt" && ext != ".cer" && ext != ".der") {
			continue
		}
		datos, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, nil, err
		}
		for _, c := range parsearTodos(datos) {
			limpiarCriticas(c)
			if c.IsCA && c.CheckSignatureFrom(c) == nil {
				raices.AddCert(c)
				n++
			} else {
				intermedios.AddCert(c)
			}
		}
	}
	if n == 0 {
		return nil, nil, fmt.Errorf("no hay certificados raíz en %s", dir)
	}
	return raices, intermedios, nil
}

func parsearTodos(datos []byte) []*x509.Certificate {
	var out []*x509.Certificate
	resto := datos
	for {
		var b *pem.Block
		b, resto = pem.Decode(resto)
		if b == nil {
			break
		}
		if c, err := x509.ParseCertificate(b.Bytes); err == nil {
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		if c, err := x509.ParseCertificate(datos); err == nil {
			out = append(out, c)
		}
	}
	return out
}

func parsearCertificado(datos []byte) (*x509.Certificate, error) {
	if c := parsearTodos(datos); len(c) > 0 {
		return c[0], nil
	}
	return nil, errors.New("certificado ilegible")
}

func descargar(c *http.Client, url string) ([]byte, error) {
	if !strings.HasPrefix(url, "https://") && !strings.HasPrefix(url, "http://") {
		return nil, fmt.Errorf("URL no admitida: %q", url)
	}
	r, err := c.Get(url)
	if err != nil {
		return nil, err
	}
	defer r.Body.Close()
	if r.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", r.StatusCode)
	}
	return io.ReadAll(io.LimitReader(r.Body, 64<<10))
}
