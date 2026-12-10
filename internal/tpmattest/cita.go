// Package tpmattest verifica citas (TPM2_Quote) con la llave pública de una AK. Es la misma comprobación que hace el motor de
// IaFrame en Python (utils/licencia_tpm.py); aquí la usan la herramienta del fabricante y los tests.
package tpmattest

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/google/go-tpm/legacy/tpm2"
)

// MagicGenerado es TPM_GENERATED_VALUE: una AK (llave restringida) solo firma estructuras que empiezan por él y que ha
// construido el propio TPM, así que no se le puede hacer firmar una cita inventada.
const MagicGenerado = 0xff544347

// NonceSolicitud es el nonce de la cita de una solicitud: liga la cita a la AK que se presenta.
func NonceSolicitud(akPublic []byte) []byte {
	h := sha256.Sum256(akPublic)
	return h[:20]
}

// Reloj es el clockInfo de la cita. Clock (ms con el TPM encendido) no se ofusca con llaves de la jerarquía de
// almacenamiento; resetCount y restartCount sí, así que no se usan.
type Reloj struct {
	ClockMS uint64
	Safe    bool
}

// VerificarCita comprueba la firma de la AK sobre la cita, que es una cita (TPM_ST_ATTEST_QUOTE) generada por un TPM y que
// lleva el nonce esperado. Devuelve el reloj del TPM.
func VerificarCita(akPub crypto.PublicKey, quote, firma, nonce []byte) (Reloj, error) {
	att, err := tpm2.DecodeAttestationData(quote)
	if err != nil {
		return Reloj{}, fmt.Errorf("cita ilegible: %w", err)
	}
	if att.Magic != MagicGenerado {
		return Reloj{}, errors.New("la cita no la generó un TPM")
	}
	if att.Type != tpm2.TagAttestQuote {
		return Reloj{}, fmt.Errorf("la estructura no es una cita (tipo 0x%x)", att.Type)
	}
	if !bytes.Equal(att.ExtraData, nonce) {
		return Reloj{}, errors.New("el nonce de la cita no coincide")
	}
	sig, err := tpm2.DecodeSignature(bytes.NewBuffer(firma))
	if err != nil {
		return Reloj{}, fmt.Errorf("firma ilegible: %w", err)
	}
	if err := verificarFirma(akPub, sig, quote); err != nil {
		return Reloj{}, err
	}
	return Reloj{ClockMS: att.ClockInfo.Clock, Safe: att.ClockInfo.Safe != 0}, nil
}

func verificarFirma(pub crypto.PublicKey, sig *tpm2.Signature, datos []byte) error {
	var algHash tpm2.Algorithm
	switch {
	case sig.RSA != nil:
		algHash = sig.RSA.HashAlg
	case sig.ECC != nil:
		algHash = sig.ECC.HashAlg
	default:
		return errors.New("firma sin parámetros")
	}
	h, err := algHash.Hash()
	if err != nil {
		return fmt.Errorf("hash de la firma no admitido: %w", err)
	}
	if h != crypto.SHA1 && h != crypto.SHA256 && h != crypto.SHA384 && h != crypto.SHA512 {
		return fmt.Errorf("hash de la firma no admitido: %v", h)
	}
	hh := h.New()
	hh.Write(datos)
	resumen := hh.Sum(nil)
	switch k := pub.(type) {
	case *rsa.PublicKey:
		if sig.RSA == nil {
			return errors.New("firma ECC con una AK RSA")
		}
		switch sig.Alg {
		case tpm2.AlgRSASSA:
			return rsa.VerifyPKCS1v15(k, h, resumen, sig.RSA.Signature)
		case tpm2.AlgRSAPSS:
			return rsa.VerifyPSS(k, h, resumen, sig.RSA.Signature, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto, Hash: h})
		}
		return fmt.Errorf("esquema de firma RSA no admitido: 0x%x", sig.Alg)
	case *ecdsa.PublicKey:
		if sig.ECC == nil || sig.Alg != tpm2.AlgECDSA {
			return errors.New("firma no ECDSA con una AK ECC")
		}
		if !ecdsa.Verify(k, resumen, sig.ECC.R, sig.ECC.S) {
			return errors.New("firma ECDSA no válida")
		}
		return nil
	}
	return fmt.Errorf("tipo de llave no admitido: %T", pub)
}
