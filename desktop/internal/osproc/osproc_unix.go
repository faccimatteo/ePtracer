//go:build !windows

package osproc

import (
	"os"
	"os/exec"
	"syscall"
)

// Detach puts the command in a process group of its own: a Ctrl-C in the
// terminal running the app must not reach it before the app stops it cleanly.
func Detach(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

// Hide does nothing here: no console windows to hide.
func Hide(cmd *exec.Cmd) {}

// Interrupt asks the process to stop, as a Ctrl-C would.
func Interrupt(p *os.Process) error { return p.Signal(syscall.SIGINT) }
