//go:build cgo && linux

// Flujo completo con el TPM simulado de go-tpm-tools (Microsoft ms-tpm-20-ref): solicitud en el agente, emisión del
// fabricante, prueba con lease y verificación de la cita. Con GENERAR_VECTOR=ruta escribe el vector que usan los tests de
// Python del motor (iaframe/tests/datos/vector_licencia_tpm.json) para comprobar su verificador con estructuras reales.
package agente

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"testing"
	"time"

	"github.com/google/go-attestation/attest"
	"github.com/google/go-tpm-tools/simulator"

	"github.com/yersisaul/iaframe-licd/internal/emisor"
	"github.com/yersisaul/iaframe-licd/internal/protocolo"
	"github.com/yersisaul/iaframe-licd/internal/tpmattest"
)

type canalSimulado struct{ *simulator.Simulator }

func (canalSimulado) MeasurementLog() ([]byte, error) { return nil, os.ErrNotExist }

// tpmSimulado reutiliza el mismo simulador entre aperturas (el agente cierra y reabre el TPM tras un error).
type tpmSimulado struct{ sim *simulator.Simulator }

func (t *tpmSimulado) abrir() (*attest.TPM, error) {
	return attest.OpenTPM(&attest.OpenConfig{CommandChannel: canalNoCerrable{canalSimulado{t.sim}}})
}

type canalNoCerrable struct{ canalSimulado }

func (canalNoCerrable) Close() error { return nil }

func nuevoSimulado(t *testing.T) (*tpmSimulado, func()) {
	sim, err := simulator.GetWithFixedSeedInsecure(1234)
	if err != nil {
		t.Fatal(err)
	}
	return &tpmSimulado{sim}, func() { sim.Close() }
}

func nuevoAgenteSim(t *testing.T, ts *tpmSimulado, dir string, ahora *time.Time) *Agente {
	return Nuevo(Config{
		DirEstado: dir,
		AbrirTPM:  ts.abrir,
		Hardware: func() protocolo.Hardware {
			return protocolo.Hardware{BoardSerial: "placa", MachineID: "maquina", MAC: "unknown_mac"}
		},
		Ahora:    func() time.Time { return *ahora },
		Registro: t.Logf,
	})
}

func TestFlujoCompletoConTPMSimulado(t *testing.T) {
	ts, cerrar := nuevoSimulado(t)
	defer cerrar()
	dir := t.TempDir()
	ahora := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	a := nuevoAgenteSim(t, ts, dir, &ahora)
	defer a.Cerrar()

	if tpm, ak := a.Estado(); !tpm || ak {
		t.Fatalf("Estado inicial = tpm %v ak %v; quiere tpm true, ak false", tpm, ak)
	}
	sol, err := a.Solicitud()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir + "/" + archivoAK); err != nil {
		t.Fatalf("la AK no se guardó: %v", err)
	}
	// Una segunda solicitud reutiliza la misma AK
	sol2, err := a.Solicitud()
	if err != nil || hex.EncodeToString(sol2.AK.Public) != hex.EncodeToString(sol.AK.Public) {
		t.Fatalf("la segunda solicitud cambió la AK (err %v)", err)
	}

	em, err := emisor.Emitir(*sol, emisor.Opciones{SinValidarEK: true})
	if err != nil {
		t.Fatalf("Emitir: %v", err)
	}
	if em.EKValidado || em.RelojSolicitudMS == 0 {
		t.Fatalf("emisión inesperada: %+v", em)
	}
	// El inventario (iaframe-licd estado) muestra la misma EK que queda en la licencia
	inv, err := a.Inventario()
	if err != nil {
		t.Fatalf("Inventario: %v", err)
	}
	encontrada := false
	for _, ek := range inv.EKs {
		encontrada = encontrada || ek.SHA256 == em.EKSHA256
	}
	if !encontrada {
		t.Fatalf("el inventario %+v no incluye la EK de la licencia %s", inv, em.EKSHA256)
	}
	// Sin raíces la validación de la EK se niega (el simulador no tiene certificado de fabricante)
	if _, err := emisor.Emitir(*sol, emisor.Opciones{DirRaices: t.TempDir()}); err == nil {
		t.Fatal("una EK sin certificado de fabricante se aceptó")
	}

	nonce := []byte("nonce-del-motor-0001")
	cita, secreto, err := a.Prueba("motor-1", nonce, &em.Credencial)
	if err != nil {
		t.Fatalf("Prueba: %v", err)
	}
	hs := sha256.Sum256(secreto)
	if hex.EncodeToString(hs[:]) != em.SecretoSHA256 {
		t.Fatal("el secreto activado no es el de la licencia")
	}
	bloque, _ := pem.Decode([]byte(em.AKPublicoPEM))
	akPub, err := x509.ParsePKIXPublicKey(bloque.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	reloj, err := tpmattest.VerificarCita(akPub, cita.Quote, cita.Firma, nonce)
	if err != nil {
		t.Fatalf("VerificarCita: %v", err)
	}
	if reloj.ClockMS < em.RelojSolicitudMS {
		t.Fatalf("el reloj del TPM retrocedió: %d < %d", reloj.ClockMS, em.RelojSolicitudMS)
	}
	// Cita con otro nonce o alterada: se rechaza
	if _, err := tpmattest.VerificarCita(akPub, cita.Quote, cita.Firma, []byte("otro-nonce-000000000")); err == nil {
		t.Fatal("se aceptó una cita con otro nonce")
	}
	alterada := append([]byte{}, cita.Quote...)
	alterada[len(alterada)-1] ^= 1
	if _, err := tpmattest.VerificarCita(akPub, alterada, cita.Firma, nonce); err == nil {
		t.Fatal("se aceptó una cita alterada")
	}

	// Lease exclusivo: otro motor espera; el mismo renueva; al liberar o caducar, entra el otro
	if _, _, err := a.Prueba("motor-2", nonce, &em.Credencial); !esCodigo(err, protocolo.CodigoLeaseOcupado) {
		t.Fatalf("otro motor obtuvo el lease: %v", err)
	}
	if _, _, err := a.Prueba("motor-1", nonce, &em.Credencial); err != nil {
		t.Fatalf("el mismo motor no pudo renovar: %v", err)
	}
	ahora = ahora.Add(LeaseTTL + time.Second)
	if _, _, err := a.Prueba("motor-2", nonce, &em.Credencial); err != nil {
		t.Fatalf("lease caducado y otro motor no entra: %v", err)
	}
	a.Liberar("motor-2")
	if _, _, err := a.Prueba("motor-1", nonce, &em.Credencial); err != nil {
		t.Fatalf("lease liberado y el motor no entra: %v", err)
	}

	// Credencial de otra AK (otra carpeta de estado en el mismo TPM: el simulador es único por proceso): no se activa con esta AK
	ahora2 := ahora
	b := nuevoAgenteSim(t, ts, t.TempDir(), &ahora2)
	defer b.Cerrar()
	solB, err := b.Solicitud()
	if err != nil {
		t.Fatal(err)
	}
	emB, err := emisor.Emitir(*solB, emisor.Opciones{SinValidarEK: true})
	if err != nil {
		t.Fatal(err)
	}
	a.Liberar("motor-1")
	if _, _, err := a.Prueba("motor-1", nonce, &emB.Credencial); !esCodigo(err, protocolo.CodigoCredencial) {
		t.Fatalf("se activó la credencial de otra AK: %v", err)
	}

	// Reinicio del agente: carga la AK guardada y vuelve a activar la credencial
	a.Cerrar()
	a2 := nuevoAgenteSim(t, ts, dir, &ahora)
	defer a2.Cerrar()
	if _, _, err := a2.Prueba("motor-3", nonce, &em.Credencial); err != nil {
		t.Fatalf("tras reiniciar el agente: %v", err)
	}

	if ruta := os.Getenv("GENERAR_VECTOR"); ruta != "" {
		escribirVector(t, ruta, sol, em, nonce, a2)
	}
}

func esCodigo(err error, codigo string) bool {
	ea, ok := err.(*ErrorAgente)
	return ok && ea.Codigo == codigo
}

func escribirVector(t *testing.T, ruta string, sol *protocolo.SolicitudTPM, em *emisor.Emision, nonce []byte, a *Agente) {
	a.Liberar("motor-3")
	r := Despachar(a, protocolo.Peticion{Op: protocolo.OpPrueba, Cliente: "motor-vector", Nonce: nonce, Credencial: &em.Credencial}, "test")
	if !r.OK {
		t.Fatalf("vector: %+v", r)
	}
	v := map[string]any{
		"descripcion":      "Generado por iaframe-licd (TestFlujoCompletoConTPMSimulado) con el TPM simulado de go-tpm-tools",
		"solicitud_tpm":    sol,
		"emision":          em,
		"respuesta_prueba": r,
	}
	datos, _ := json.MarshalIndent(v, "", "  ")
	if err := os.WriteFile(ruta, datos, 0o644); err != nil {
		t.Fatal(err)
	}
}
