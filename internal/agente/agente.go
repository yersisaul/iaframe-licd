// Package agente es el núcleo de iaframe-licd: la AK del TPM (creación, persistencia y carga), la solicitud de activación,
// la activación de la credencial de la licencia y las citas con lease exclusivo.
package agente

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/google/go-attestation/attest"

	"github.com/yersisaul/iaframe-licd/internal/nvcadena"
	"github.com/yersisaul/iaframe-licd/internal/protocolo"
	"github.com/yersisaul/iaframe-licd/internal/tpmattest"
)

// LeaseTTL: un motor que deja de renovar (caído o desconectado) libera el TPM a los 90 s. El motor renueva cada 30 s.
const LeaseTTL = 90 * time.Second

const archivoAK = "ak.blob"

// ErrorAgente lleva el código estable del protocolo.
type ErrorAgente struct {
	Codigo      string
	Mensaje     string
	ReintentarS int
}

func (e *ErrorAgente) Error() string { return e.Codigo + ": " + e.Mensaje }

func fallo(codigo, formato string, args ...any) *ErrorAgente {
	return &ErrorAgente{Codigo: codigo, Mensaje: fmt.Sprintf(formato, args...)}
}

type Config struct {
	DirEstado     string                             // ak.blob (la AK cifrada por el TPM: solo se puede cargar en ese TPM)
	AbrirTPM      func() (*attest.TPM, error)        // attest.OpenTPM en producción; el simulador en los tests
	AbrirTPMCrudo func() (io.ReadWriteCloser, error) // Opcional: lectura de la cadena de la EK en la NV (Intel PTT); nil = no se lee
	Hardware      func() protocolo.Hardware          // hw.Leer en producción
	Ahora         func() time.Time                   // time.Now en producción
	Registro      func(formato string, args ...any)  // log.Printf en producción
}

type Agente struct {
	cfg Config

	mu       sync.Mutex
	tpm      *attest.TPM
	ak       *attest.AK
	secretos map[[32]byte][]byte // Credencial ya activada -> secreto (en memoria: se repite ActivateCredential al reiniciar)
	lease    struct {
		cliente string
		expira  time.Time
	}
}

func Nuevo(cfg Config) *Agente {
	if cfg.Ahora == nil {
		cfg.Ahora = time.Now
	}
	if cfg.Registro == nil {
		cfg.Registro = func(string, ...any) {}
	}
	return &Agente{cfg: cfg, secretos: map[[32]byte][]byte{}}
}

// Cerrar libera la AK y el TPM.
func (a *Agente) Cerrar() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.cerrarTPM()
}

func (a *Agente) cerrarTPM() {
	if a.ak != nil && a.tpm != nil {
		a.ak.Close(a.tpm)
	}
	if a.tpm != nil {
		a.tpm.Close()
	}
	a.ak, a.tpm = nil, nil
}

func (a *Agente) abrir() error {
	if a.tpm != nil {
		return nil
	}
	t, err := a.cfg.AbrirTPM()
	if err != nil {
		return fallo(protocolo.CodigoSinTPM, "no se pudo abrir el TPM: %v", err)
	}
	a.tpm = t
	return nil
}

// cargarAK carga la AK guardada; con crear, la crea si no existe o ya no se puede cargar (TPM borrado).
func (a *Agente) cargarAK(crear bool) error {
	if a.ak != nil {
		return nil
	}
	if err := a.abrir(); err != nil {
		return err
	}
	ruta := filepath.Join(a.cfg.DirEstado, archivoAK)
	if blob, err := os.ReadFile(ruta); err == nil {
		ak, err := a.tpm.LoadAK(blob)
		if err == nil {
			a.ak = ak
			return nil
		}
		a.cfg.Registro("[licd] La AK guardada no se puede cargar en este TPM (%v)", err)
		if !crear {
			return fallo(protocolo.CodigoSinAK, "la AK guardada no se puede cargar en este TPM: hace falta una licencia nueva")
		}
		_ = os.Rename(ruta, ruta+".anterior")
	} else if !crear {
		return fallo(protocolo.CodigoSinAK, "este equipo aún no tiene AK: publique una solicitud de licencia")
	}
	ak, err := a.tpm.NewAK(nil)
	if err != nil {
		return fallo(protocolo.CodigoInterno, "no se pudo crear la AK: %v", err)
	}
	blob, err := ak.Marshal()
	if err != nil {
		ak.Close(a.tpm)
		return fallo(protocolo.CodigoInterno, "no se pudo serializar la AK: %v", err)
	}
	if err := escribirAtomico(ruta, blob); err != nil {
		ak.Close(a.tpm)
		return fallo(protocolo.CodigoInterno, "no se pudo guardar la AK: %v", err)
	}
	a.cfg.Registro("[licd] AK nueva creada en el TPM")
	a.ak = ak
	return nil
}

func escribirAtomico(ruta string, datos []byte) error {
	if err := os.MkdirAll(filepath.Dir(ruta), 0o700); err != nil {
		return err
	}
	tmp := ruta + ".tmp"
	if err := os.WriteFile(tmp, datos, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, ruta)
}

// conTPM ejecuta f con el lock tomado. Si el TPM falla, lo cierra para reabrirlo en la siguiente petición (driver reiniciado,
// TPM ocupado por otro proceso...).
func (a *Agente) conTPM(f func() error) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	err := f()
	var ea *ErrorAgente
	if err != nil && (!errors.As(err, &ea) || ea.Codigo == protocolo.CodigoInterno) {
		a.cerrarTPM()
	}
	return err
}

func (a *Agente) Estado() (tieneTPM, tieneAK bool) {
	_ = a.conTPM(func() error {
		if a.abrir() == nil {
			tieneTPM = true
			tieneAK = a.cargarAK(false) == nil
		}
		return nil
	})
	return
}

// InventarioEK describe el TPM y sus EK para el inventario de la flota: qué certificados raíz de fabricante hacen falta en
// licence-generator/raices_ek/. No crea la AK ni toma el lease.
type InventarioEK struct {
	Fabricante string    `json:"fabricante,omitempty"`
	EKs        []EKVista `json:"eks,omitempty"`
}

type EKVista struct {
	Tipo           string `json:"tipo"`                      // RSA o ECC
	SHA256         string `json:"sha256"`                    // Igual que ek_sha256 de la licencia v2
	Emisor         string `json:"emisor,omitempty"`          // Emisor del certificado de la EK: su raíz va en raices_ek/
	CertificadoURL string `json:"certificado_url,omitempty"` // fTPM de Intel/AMD: el certificado se descarga de aquí
	SinCertificado bool   `json:"sin_certificado,omitempty"` // Ni certificado ni URL: este TPM no puede recibir licencia v2 validada
}

func (a *Agente) Inventario() (*InventarioEK, error) {
	var out *InventarioEK
	err := a.conTPM(func() error {
		if err := a.abrir(); err != nil {
			return err
		}
		inv := &InventarioEK{}
		if info, err := a.tpm.Info(); err == nil {
			inv.Fabricante = info.Manufacturer.String()
		}
		eks, err := a.tpm.EKs()
		if err != nil {
			return fallo(protocolo.CodigoInterno, "no se pudo leer la EK del TPM: %v", err)
		}
		for _, ek := range eks {
			der, err := x509.MarshalPKIXPublicKey(ek.Public)
			if err != nil {
				continue
			}
			suma := sha256.Sum256(der)
			v := EKVista{Tipo: "RSA", SHA256: hex.EncodeToString(suma[:]), CertificadoURL: ek.CertificateURL}
			if _, ok := ek.Public.(*ecdsa.PublicKey); ok {
				v.Tipo = "ECC"
			}
			if ek.Certificate != nil {
				v.Emisor = ek.Certificate.Issuer.String()
			}
			v.SinCertificado = ek.Certificate == nil && ek.CertificateURL == ""
			inv.EKs = append(inv.EKs, v)
		}
		out = inv
		return nil
	})
	return out, err
}

func (a *Agente) Hardware() protocolo.Hardware {
	return a.cfg.Hardware()
}

// Solicitud prepara el bloque "tpm" de la solicitud de licencia: EKs (con su certificado o la URL del fabricante), los
// parámetros de la AK y una cita cuyo nonce es SHA-256(AK.Public)[:20], para que el fabricante sepa el reloj del TPM.
func (a *Agente) Solicitud() (*protocolo.SolicitudTPM, error) {
	var out *protocolo.SolicitudTPM
	err := a.conTPM(func() error {
		if err := a.cargarAK(true); err != nil {
			return err
		}
		eks, err := a.tpm.EKs()
		if err != nil || len(eks) == 0 {
			return fallo(protocolo.CodigoInterno, "no se pudo leer la EK del TPM: %v", err)
		}
		s := &protocolo.SolicitudTPM{Version: 1}
		if info, err := a.tpm.Info(); err == nil {
			s.Fabricante = info.Manufacturer.String()
		}
		for _, ek := range eks {
			der, err := x509.MarshalPKIXPublicKey(ek.Public)
			if err != nil {
				continue
			}
			e := protocolo.EK{PublicoDER: der, CertificadoURL: ek.CertificateURL}
			if ek.Certificate != nil {
				e.CertificadoDER = ek.Certificate.Raw
			}
			s.EKs = append(s.EKs, e)
		}
		if len(s.EKs) == 0 {
			return fallo(protocolo.CodigoInterno, "ninguna EK del TPM se pudo serializar")
		}
		s.CadenaDER = a.cadenaNV()
		p := a.ak.AttestationParameters()
		s.AK = protocolo.AK{Public: p.Public, CreateData: p.CreateData, CreateAttestation: p.CreateAttestation, CreateSignature: p.CreateSignature}
		nonce := tpmattest.NonceSolicitud(p.Public)
		q, err := a.citar(nonce)
		if err != nil {
			return err
		}
		s.Cita = protocolo.Cita{Nonce: nonce, Quote: q.Quote, Firma: q.Signature}
		out = s
		return nil
	})
	return out, err
}

func (a *Agente) citar(nonce []byte) (*attest.Quote, error) {
	q, err := a.ak.Quote(a.tpm, nonce, attest.HashSHA256)
	if err != nil { // TPM con el banco SHA-256 desactivado
		q, err = a.ak.Quote(a.tpm, nonce, attest.HashSHA1)
	}
	if err != nil {
		return nil, fallo(protocolo.CodigoInterno, "el TPM no pudo firmar la cita: %v", err)
	}
	return q, nil
}

// Prueba responde al desafío del motor: toma o renueva el lease del cliente, activa la credencial de la licencia (solo el
// TPM que tiene la EK y la AK de la licencia puede) y cita el nonce con la AK.
func (a *Agente) Prueba(cliente string, nonce []byte, cred *protocolo.Credencial) (*protocolo.Cita, []byte, error) {
	if cliente == "" || len(cliente) > 128 {
		return nil, nil, fallo(protocolo.CodigoPeticion, "cliente inválido")
	}
	if len(nonce) < 16 || len(nonce) > 32 {
		return nil, nil, fallo(protocolo.CodigoPeticion, "el nonce debe tener entre 16 y 32 bytes")
	}
	if cred == nil || len(cred.Credential) == 0 || len(cred.Secret) == 0 {
		return nil, nil, fallo(protocolo.CodigoPeticion, "falta la credencial de la licencia")
	}
	var cita *protocolo.Cita
	var secreto []byte
	err := a.conTPM(func() error {
		ahora := a.cfg.Ahora()
		if a.lease.cliente != "" && a.lease.cliente != cliente && ahora.Before(a.lease.expira) {
			return &ErrorAgente{Codigo: protocolo.CodigoLeaseOcupado, Mensaje: "otro motor de IaFrame usa la licencia de este equipo",
				ReintentarS: int(a.lease.expira.Sub(ahora).Seconds()) + 1}
		}
		if err := a.cargarAK(false); err != nil {
			return err
		}
		clave := sha256.Sum256(append(append([]byte{}, cred.Credential...), cred.Secret...))
		s, ok := a.secretos[clave]
		if !ok {
			var err error
			s, err = a.ak.ActivateCredential(a.tpm, attest.EncryptedCredential{Credential: cred.Credential, Secret: cred.Secret})
			if err != nil {
				return fallo(protocolo.CodigoCredencial, "la credencial de la licencia no corresponde a la EK y la AK de este TPM: %v", err)
			}
			a.secretos[clave] = s
		}
		q, err := a.citar(nonce)
		if err != nil {
			return err
		}
		a.lease.cliente, a.lease.expira = cliente, ahora.Add(LeaseTTL)
		cita = &protocolo.Cita{Nonce: nonce, Quote: q.Quote, Firma: q.Signature}
		secreto = s
		return nil
	})
	return cita, secreto, err
}

// Liberar suelta el lease si es de ese cliente.
func (a *Agente) Liberar(cliente string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.lease.cliente == cliente {
		a.lease.cliente = ""
	}
}

// EKs devuelve las EK del TPM con su certificado (o la URL del fabricante), sin crear la AK ni tomar el lease.
func (a *Agente) EKs() ([]protocolo.EK, [][]byte, error) {
	var out []protocolo.EK
	var cadena [][]byte
	err := a.conTPM(func() error {
		if err := a.abrir(); err != nil {
			return err
		}
		eks, err := a.tpm.EKs()
		if err != nil {
			return fallo(protocolo.CodigoInterno, "no se pudo leer la EK del TPM: %v", err)
		}
		for _, ek := range eks {
			der, err := x509.MarshalPKIXPublicKey(ek.Public)
			if err != nil {
				continue
			}
			e := protocolo.EK{PublicoDER: der, CertificadoURL: ek.CertificateURL}
			if ek.Certificate != nil {
				e.CertificadoDER = ek.Certificate.Raw
			}
			out = append(out, e)
		}
		cadena = a.cadenaNV()
		return nil
	})
	return out, cadena, err
}

// cadenaNV lee las intermedias de la EK guardadas en la NV del TPM. Si no se puede (TPM sin ellas, permisos), la solicitud
// sigue sin ellas: el emisor las descarga por AIA cuando el fabricante las publica.
func (a *Agente) cadenaNV() [][]byte {
	if a.cfg.AbrirTPMCrudo == nil {
		return nil
	}
	rw, err := a.cfg.AbrirTPMCrudo()
	if err != nil {
		a.cfg.Registro("[licd] no se pudo abrir el TPM para leer la cadena de la EK: %v", err)
		return nil
	}
	defer rw.Close()
	cadena, err := nvcadena.Leer(rw)
	if err != nil && len(cadena) == 0 {
		a.cfg.Registro("[licd] no se pudo leer la cadena de la EK de la NV: %v", err)
	}
	return cadena
}
