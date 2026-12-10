//go:build windows

package osproc

import (
	"os"
	"os/exec"
	"syscall"
)

// createNoWindow is CREATE_NO_WINDOW: a console program started from a GUI
// app would otherwise open a console window of its own.
const createNoWindow = 0x08000000

// Detach gives the command a process group of its own and no console window.
func Detach(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP | createNoWindow,
		HideWindow:    true,
	}
}

// Hide starts the command without a console window.
func Hide(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createNoWindow, HideWindow: true}
}

// Interrupt stops the process. Windows has no SIGINT to send to another
// process; what runs here is adb, whose end closes the session on the device.
func Interrupt(p *os.Process) error { return p.Kill() }
