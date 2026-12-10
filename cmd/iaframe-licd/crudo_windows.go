package main

import (
	"io"

	"github.com/google/go-tpm/tpmutil"
)

// abrirTPMCrudo: conexión directa (TBS) para leer la cadena de la EK de la NV; la AK sigue en el proveedor PCP de go-attestation.
func abrirTPMCrudo() (io.ReadWriteCloser, error) { return tpmutil.OpenTPM() }
