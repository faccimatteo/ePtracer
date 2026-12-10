// Package tracer drives a local ePtracer binary: it finds it, checks the
// machine, lists the processes that can be traced and runs a tracing session
// through pkexec, reading the --json event stream.
//
// Nothing here depends on the GUI toolkit, so it builds and tests anywhere.
package tracer

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
)

// ErrNoBinary is returned when no ePtracer binary could be found.
var ErrNoBinary = errors.New("ePtracer binary not found")

// ErrNoLocal is returned on an OS whose processes cannot be traced: ePtracer
// is eBPF, a Linux kernel feature. Android devices work from any OS.
var ErrNoLocal = errors.New("processes of this computer can be traced on Linux only: " +
	"trace an Android device instead")

// Locate returns the absolute path of the ePtracer binary to run. pkexec needs
// an absolute path, and the polkit policy names one, so the order is:
//
//  1. $EPTRACER
//  2. next to the app's own executable (a bundled build)
//  3. /usr/lib/eptracer/eptracer, /usr/local/lib/eptracer/eptracer (packages)
//  4. the repository root, for `wails dev` from desktop/
//  5. $PATH
func Locate() (string, error) {
	var cands []string
	if p := os.Getenv("EPTRACER"); p != "" {
		cands = append(cands, p)
	}
	if exe, err := os.Executable(); err == nil {
		cands = append(cands, filepath.Join(filepath.Dir(exe), "eptracer"))
	}
	cands = append(cands, "/usr/lib/eptracer/eptracer", "/usr/local/lib/eptracer/eptracer")
	if wd, err := os.Getwd(); err == nil {
		cands = append(cands, filepath.Join(wd, "..", "eptracer"), filepath.Join(wd, "eptracer"))
	}
	for _, c := range cands {
		if isExecutable(c) {
			return filepath.Abs(c)
		}
	}
	if p, err := exec.LookPath("eptracer"); err == nil {
		return filepath.Abs(p)
	}
	return "", ErrNoBinary
}

func isExecutable(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0o111 != 0
}
