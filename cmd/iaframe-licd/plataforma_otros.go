//go:build !windows

package main

import "errors"

const (
	direccionPorDefecto = "unix:/run/iaframe-licd/agent.sock"
	dirEstadoPorDefecto = "/var/lib/iaframe-licd"
)

func esServicioWindows() bool  { return false }
func ejecutarServicioWindows() {}

func instalarServicio(string, string) error {
	return errors.New("en Linux use la unidad systemd (deploy/iaframe-licd.service) o el contenedor (deploy/compose.yml)")
}

func desinstalarServicio() error { return instalarServicio("", "") }

const notaAK = ""
