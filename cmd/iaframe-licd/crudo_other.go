//go:build !windows

package main

import (
	"io"

	"github.com/google/go-tpm/tpmutil"
)

// abrirTPMCrudo: conexión directa al gestor de recursos del kernel para leer la cadena de la EK de la NV.
func abrirTPMCrudo() (io.ReadWriteCloser, error) {
	rw, err := tpmutil.OpenTPM("/dev/tpmrm0")
	if err != nil {
		return tpmutil.OpenTPM("/dev/tpm0")
	}
	return rw, nil
}
