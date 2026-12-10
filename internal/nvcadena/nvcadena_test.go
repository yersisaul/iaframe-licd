package nvcadena

import (
	"bytes"
	"testing"
)

func TestSepararVariosCertificadosConRelleno(t *testing.T) {
	a := []byte{0x30, 0x03, 0x02, 0x01, 0x05}
	b := append([]byte{0x30, 0x82, 0x01, 0x00}, bytes.Repeat([]byte{0x04}, 256)...)
	datos := append(append(append([]byte{}, a...), b...), 0xFF, 0xFF, 0x00)
	partes := Separar(datos)
	if len(partes) != 2 || !bytes.Equal(partes[0], a) || !bytes.Equal(partes[1], b) {
		t.Fatalf("se esperaban 2 certificados, hay %d", len(partes))
	}
	if len(Separar([]byte{0xFF, 0xFF})) != 0 {
		t.Fatal("el relleno no es un certificado")
	}
}
