package emisor

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/yersisaul/iaframe-licd/internal/protocolo"
)

func certPrueba(t *testing.T, cn string, pub *rsa.PublicKey, padre *x509.Certificate, firma *rsa.PrivateKey, ca bool, aia string) *x509.Certificate {
	t.Helper()
	plantilla := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: ca, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageKeyEncipherment,
	}
	if aia != "" {
		plantilla.IssuingCertificateURL = []string{aia}
	}
	if padre == nil {
		padre = plantilla
	}
	der, err := x509.CreateCertificate(rand.Reader, plantilla, padre, pub, firma)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// EK → intermedia → raíz, con las dos últimas solo accesibles por AIA (como en Intel PTT)
func TestCadenaEKSigueAIAHastaLaRaiz(t *testing.T) {
	kRaiz, _ := rsa.GenerateKey(rand.Reader, 2048)
	kInter, _ := rsa.GenerateKey(rand.Reader, 2048)
	kEK, _ := rsa.GenerateKey(rand.Reader, 2048)
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	defer srv.Close()
	raiz := certPrueba(t, "Raiz de prueba", &kRaiz.PublicKey, nil, kRaiz, true, "")
	inter := certPrueba(t, "Intermedia de prueba", &kInter.PublicKey, raiz, kRaiz, true, srv.URL+"/raiz.cer")
	ek := certPrueba(t, "", &kEK.PublicKey, inter, kInter, false, srv.URL+"/inter.cer")
	mux.HandleFunc("/raiz.cer", func(w http.ResponseWriter, _ *http.Request) { w.Write(raiz.Raw) })
	mux.HandleFunc("/inter.cer", func(w http.ResponseWriter, _ *http.Request) { w.Write(inter.Raw) })

	cadena, err := CadenaEK(protocolo.EK{CertificadoDER: ek.Raw}, nil, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	if len(cadena) != 3 || !cadena[2].Autofirmado || cadena[1].Autofirmado || cadena[2].Cert.Subject.CommonName != "Raiz de prueba" {
		t.Fatalf("cadena inesperada: %d eslabones", len(cadena))
	}
	if cadena[1].Origen != srv.URL+"/inter.cer" || cadena[0].Origen != "TPM" {
		t.Fatal("origen de los certificados incorrecto")
	}
}

func TestCadenaEKIncompletaDevuelveLoConseguido(t *testing.T) {
	kRaiz, _ := rsa.GenerateKey(rand.Reader, 2048)
	kEK, _ := rsa.GenerateKey(rand.Reader, 2048)
	raiz := certPrueba(t, "Raiz", &kRaiz.PublicKey, nil, kRaiz, true, "")
	ek := certPrueba(t, "", &kEK.PublicKey, raiz, kRaiz, false, "")
	cadena, err := CadenaEK(protocolo.EK{CertificadoDER: ek.Raw}, nil, nil)
	if err == nil || len(cadena) != 1 {
		t.Fatalf("se esperaba error y solo la EK: %v, %d", err, len(cadena))
	}
}

// Como Intel PTT: la EK no tiene AIA; su emisor viene en la NV del TPM y desde ahí se sigue por AIA hasta la raíz
func TestCadenaEKUsaLasIntermediasDelTPM(t *testing.T) {
	kRaiz, _ := rsa.GenerateKey(rand.Reader, 2048)
	kPTT, _ := rsa.GenerateKey(rand.Reader, 2048)
	kEK, _ := rsa.GenerateKey(rand.Reader, 2048)
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	defer srv.Close()
	raiz := certPrueba(t, "Raiz del fabricante", &kRaiz.PublicKey, nil, kRaiz, true, "")
	ptt := certPrueba(t, "PTT del chip", &kPTT.PublicKey, raiz, kRaiz, true, srv.URL+"/raiz.cer")
	ek := certPrueba(t, "", &kEK.PublicKey, ptt, kPTT, false, "")
	mux.HandleFunc("/raiz.cer", func(w http.ResponseWriter, _ *http.Request) { w.Write(raiz.Raw) })

	if _, err := CadenaEK(protocolo.EK{CertificadoDER: ek.Raw}, nil, srv.Client()); err == nil {
		t.Fatal("sin la intermedia del TPM la cadena no puede completarse")
	}
	cadena, err := CadenaEK(protocolo.EK{CertificadoDER: ek.Raw}, [][]byte{ptt.Raw}, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	if len(cadena) != 3 || cadena[1].Origen != "TPM" || !cadena[2].Autofirmado {
		t.Fatalf("cadena inesperada: %d eslabones", len(cadena))
	}

	// validarEK acepta la EK con solo la raíz en raices_ek/
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "raiz.cer"), raiz.Raw, 0o644); err != nil {
		t.Fatal(err)
	}
	pubDER, _ := x509.MarshalPKIXPublicKey(&kEK.PublicKey)
	op := Opciones{DirRaices: dir, ClienteHTTP: srv.Client()}
	if _, err := validarEK(protocolo.EK{PublicoDER: pubDER, CertificadoDER: ek.Raw}, &kEK.PublicKey, [][]byte{ptt.Raw}, op); err != nil {
		t.Fatalf("validarEK con la cadena del TPM: %v", err)
	}
	if _, err := validarEK(protocolo.EK{PublicoDER: pubDER, CertificadoDER: ek.Raw}, &kEK.PublicKey, nil, op); err == nil {
		t.Fatal("validarEK sin la cadena del TPM no debería aceptar la EK")
	}
}
