// Package tracer drives a local ePtracer binary: it finds it, checks the
// machine, lists the processes that can be traced and runs a tracing session
// through pkexec, reading the --json event stream.
//
// Nothing here depends on the GUI toolkit, so it builds and tests anywhere.
package tracer

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/faccimatteo/ePtracer/desktop/internal/bundle"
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
//  2. next to the app's own executable (the release archive)
//  3. /usr/lib/eptracer/eptracer, /usr/local/lib/eptracer/eptracer (packages)
//  4. the static build embedded in the app, written to the user's cache: the
//     app alone is enough, from any directory
//  5. the repository root, for a development build that embeds none: from
//     desktop/build/bin/ (`wails build`) or the working directory (`wails dev`)
//  6. $PATH
//
// The binary runs as root, so nothing found from the working directory or
// $PATH wins over the embedded copy.
func Locate() (string, error) {
	var cands []string
	if p := os.Getenv("EPTRACER"); p != "" {
		cands = append(cands, p)
	}
	var repo string
	if exe, err := os.Executable(); err == nil {
		if exe, err := filepath.EvalSymlinks(exe); err == nil {
			dir := filepath.Dir(exe)
			cands = append(cands, filepath.Join(dir, "eptracer"))
			if filepath.Base(dir) == "bin" && filepath.Base(filepath.Dir(dir)) == "build" {
				repo = filepath.Join(dir, "..", "..", "..", "eptracer")
			}
		}
	}
	cands = append(cands, "/usr/lib/eptracer/eptracer", "/usr/local/lib/eptracer/eptracer")
	if p, ok := firstExecutable(cands); ok {
		return filepath.Abs(p)
	}

	if p, err := bundle.Binary(bundle.HostName()); err == nil {
		return p, nil
	} else if !errors.Is(err, bundle.ErrNotBundled) {
		return "", fmt.Errorf("the ePtracer embedded in the app: %w", err)
	}

	cands = nil
	if repo != "" {
		cands = append(cands, repo)
	}
	if wd, err := os.Getwd(); err == nil {
		cands = append(cands, filepath.Join(wd, "..", "eptracer"), filepath.Join(wd, "eptracer"))
	}
	if p, ok := firstExecutable(cands); ok {
		return filepath.Abs(p)
	}
	if p, err := exec.LookPath("eptracer"); err == nil {
		return filepath.Abs(p)
	}
	return "", ErrNoBinary
}

func firstExecutable(cands []string) (string, bool) {
	for _, c := range cands {
		if isExecutable(c) {
			return c, true
		}
	}
	return "", false
}

func isExecutable(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0o111 != 0
}
