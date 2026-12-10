package android

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/faccimatteo/ePtracer/desktop/internal/tracer"
)

// RemoteBinary is where the app installs ePtracer on the device.
const RemoteBinary = "/data/local/tmp/eptracer-desktop"

// Info is what the app shows about a device before tracing on it.
type Info struct {
	Serial  string `json:"serial"`
	Model   string `json:"model"`
	Android string `json:"android"`
	ABI     string `json:"abi"`
	Kernel  string `json:"kernel"`

	Root    bool   `json:"root"`
	RootErr string `json:"rootErr,omitempty"`

	// Binary: the local file pushed for this ABI, and whether it was
	// pushed now (false: already there and identical).
	Binary    string `json:"binary"`
	Pushed    bool   `json:"pushed"`
	BinaryErr string `json:"binaryErr,omitempty"`

	Items     []tracer.CheckItem `json:"items"`
	Supported bool               `json:"supported"`
}

// Inspect reads the device's properties, checks root, installs the binary
// and runs ePtracer's preflight there. Every step that fails is reported in
// the Info, not as an error: the UI shows what is missing.
func Inspect(ctx context.Context, serial string) Info {
	in := Info{Serial: serial}
	props, err := shell(ctx, serial,
		"getprop ro.product.model; getprop ro.build.version.release; getprop ro.product.cpu.abi; uname -r")
	if err != nil {
		in.RootErr = err.Error()
		return in
	}
	p := strings.Split(props, "\n")
	for len(p) < 4 {
		p = append(p, "")
	}
	in.Model, in.Android, in.ABI, in.Kernel =
		strings.TrimSpace(p[0]), strings.TrimSpace(p[1]), strings.TrimSpace(p[2]), strings.TrimSpace(p[3])

	id, err := rootShell(ctx, serial, "id")
	switch {
	case err != nil:
		in.RootErr = "su failed: the device is not rooted, or root was not granted to the shell (Magisk: Superuser > Shell)"
	case !strings.Contains(id, "uid=0"):
		in.RootErr = "su did not give root: " + id
	default:
		in.Root = true
	}

	local, err := LocalBinary(in.ABI)
	if err != nil {
		in.BinaryErr = err.Error()
		return in
	}
	in.Binary = local
	if in.Pushed, err = ensureBinary(ctx, serial, local); err != nil {
		in.BinaryErr = err.Error()
		return in
	}
	if !in.Root {
		return in
	}
	out, _ := rootShell(ctx, serial, RemoteBinary+" --check --json")
	in.Items, in.Supported = parseCheck(out)
	return in
}

func parseCheck(out string) ([]tracer.CheckItem, bool) {
	var items []tracer.CheckItem
	supported := false
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		var ev struct {
			Type      string `json:"type"`
			Supported bool   `json:"supported"`
			tracer.CheckItem
		}
		if json.Unmarshal(sc.Bytes(), &ev) != nil {
			continue
		}
		switch ev.Type {
		case "check":
			items = append(items, ev.CheckItem)
		case "check.summary":
			supported = ev.Supported
		}
	}
	return items, supported
}

// archOf maps an Android ABI to the name of the static build.
func archOf(abi string) (string, error) {
	switch {
	case strings.HasPrefix(abi, "arm64"):
		return "aarch64", nil
	case abi == "x86_64":
		return "x86_64", nil
	}
	return "", fmt.Errorf("no ePtracer build for the %q ABI (64-bit ARM and x86_64 only)", abi)
}

// LocalBinary finds the static ePtracer build for an ABI: $EPTRACER_DIST,
// next to the app, /usr/lib/eptracer, the copy embedded in the app (a
// release build), then the repository's dist/ (a development build, which
// embeds none). The binary runs as root on the device, so a dist/ found
// from the current directory never wins over the embedded copy.
func LocalBinary(abi string) (string, error) {
	arch, err := archOf(abi)
	if err != nil {
		return "", err
	}
	name := "eptracer-" + arch
	var dirs []string
	if d := os.Getenv("EPTRACER_DIST"); d != "" {
		dirs = append(dirs, d)
	}
	if exe, err := os.Executable(); err == nil {
		dirs = append(dirs, filepath.Dir(exe))
	}
	dirs = append(dirs, "/usr/lib/eptracer", "/usr/local/lib/eptracer")
	if p, ok := firstFile(dirs, name); ok {
		return filepath.Abs(p)
	}
	if p, err := bundledBinary(name); err == nil {
		return p, nil
	} else if !errors.Is(err, errNotBundled) {
		return "", fmt.Errorf("the %s embedded in the app: %w", name, err)
	}
	// the repository's dist/, from desktop/ or anywhere below it
	dirs = nil
	if wd, err := os.Getwd(); err == nil {
		for d, i := wd, 0; i < 5; d, i = filepath.Dir(d), i+1 {
			dirs = append(dirs, filepath.Join(d, "dist"))
		}
	}
	if p, ok := firstFile(dirs, name); ok {
		return filepath.Abs(p)
	}
	return "", fmt.Errorf("%s not found: build it with scripts/build-static.sh (DOCKER_PLATFORM=linux/arm64 for a phone)", name)
}

func firstFile(dirs []string, name string) (string, bool) {
	for _, d := range dirs {
		p := filepath.Join(d, name)
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
			return p, true
		}
	}
	return "", false
}

// ensureBinary pushes local to RemoteBinary unless an identical copy is
// there already. Reports whether it pushed.
func ensureBinary(ctx context.Context, serial, local string) (bool, error) {
	sum, err := fileSHA256(local)
	if err != nil {
		return false, err
	}
	remote, _ := shell(ctx, serial, "sha256sum "+RemoteBinary+" 2>/dev/null")
	if f := strings.Fields(remote); len(f) > 0 && f[0] == sum {
		return false, nil
	}
	if _, err := run(ctx, serial, "push", local, RemoteBinary); err != nil {
		return false, err
	}
	if _, err := shell(ctx, serial, "chmod 755 "+RemoteBinary); err != nil {
		return true, err
	}
	remote, _ = shell(ctx, serial, "sha256sum "+RemoteBinary)
	if f := strings.Fields(remote); len(f) == 0 || f[0] != sum {
		return true, errors.New("the binary on the device does not match after the push")
	}
	return true, nil
}

func fileSHA256(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
