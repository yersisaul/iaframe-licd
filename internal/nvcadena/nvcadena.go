// Package nvcadena lee los certificados intermedios de la EK que algunos TPM guardan en su NV (rango TCG 0x01C00100-0x01C001FF).
// Intel PTT guarda ahí la cadena propia de cada chip (CSME ... PTT → Kernel CA → ROM CA), que no se puede descargar: sin ella
// el certificado de la EK no llega a la raíz de Intel. go-attestation no la lee, así que se usa una conexión directa al TPM.
package nvcadena

import (
	"encoding/asn1"
	"io"

	"github.com/google/go-tpm/legacy/tpm2"
	"github.com/google/go-tpm/tpmutil"
)

const (
	primerIndice = tpmutil.Handle(0x01C00100)
	ultimoIndice = tpmutil.Handle(0x01C001FF)
)

// Leer devuelve los certificados (DER) de los índices NV de la cadena de la EK. Un índice que no se puede leer se omite.
func Leer(rw io.ReadWriter) ([][]byte, error) {
	var out [][]byte
	siguiente := uint32(primerIndice)
	for {
		handles, mas, err := tpm2.GetCapability(rw, tpm2.CapabilityHandles, 64, siguiente)
		if err != nil {
			return out, err
		}
		for _, v := range handles {
			h, ok := v.(tpmutil.Handle)
			if !ok || h > ultimoIndice {
				return out, nil
			}
			siguiente = uint32(h) + 1
			datos, err := tpm2.NVReadEx(rw, h, tpm2.HandleOwner, "", 0)
			if err != nil {
				if datos, err = tpm2.NVReadEx(rw, h, h, "", 0); err != nil {
					continue
				}
			}
			out = append(out, Separar(datos)...)
		}
		if !mas || len(handles) == 0 {
			return out, nil
		}
	}
}

// Separar parte un bloque con uno o varios certificados DER seguidos (con o sin relleno al final).
func Separar(datos []byte) [][]byte {
	var out [][]byte
	for len(datos) > 0 && datos[0] == 0x30 {
		var v asn1.RawValue
		resto, err := asn1.Unmarshal(datos, &v)
		if err != nil {
			break
		}
		out = append(out, v.FullBytes)
		datos = resto
	}
	return out
}
