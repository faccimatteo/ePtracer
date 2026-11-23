// Package android drives ePtracer on a rooted Android device over adb: it
// lists devices and apps, installs the right static binary, and runs a
// session with `adb shell su -c`, wiring the proxy ports with adb forward and
// adb reverse so the user never has to.
package android

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ErrNoAdb is returned when the adb tool cannot be found.
var ErrNoAdb = errors.New("adb not found: install Android platform-tools")

// Adb returns the adb executable: $ADB, $PATH, then the SDK locations.
func Adb() (string, error) {
	if p := os.Getenv("ADB"); p != "" {
		return p, nil
	}
	if p, err := exec.LookPath("adb"); err == nil {
		return p, nil
	}
	for _, env := range []string{"ANDROID_HOME", "ANDROID_SDK_ROOT"} {
		if d := os.Getenv(env); d != "" {
			p := filepath.Join(d, "platform-tools", "adb")
			if _, err := os.Stat(p); err == nil {
				return p, nil
			}
		}
	}
	if home, err := os.UserHomeDir(); err == nil {
		p := filepath.Join(home, "Android", "Sdk", "platform-tools", "adb")
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
	}
	return "", ErrNoAdb
}

// run runs adb with the arguments (prefixed by -s serial when given).
func run(ctx context.Context, serial string, args ...string) ([]byte, error) {
	adb, err := Adb()
	if err != nil {
		return nil, err
	}
	if serial != "" {
		args = append([]string{"-s", serial}, args...)
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, adb, args...)
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return out, fmt.Errorf("adb %s: %s", strings.Join(args, " "), msg)
	}
	return out, nil
}

// shell runs a command on the device as the shell user.
func shell(ctx context.Context, serial, cmd string) (string, error) {
	out, err := run(ctx, serial, "shell", cmd)
	return strings.TrimSpace(string(out)), err
}

// rootShell runs a command as root. cmd is passed to `su -c` in single
// quotes, so it must not contain one.
func rootShell(ctx context.Context, serial, cmd string) (string, error) {
	if strings.Contains(cmd, "'") {
		return "", errors.New("internal: quote in a root command")
	}
	return shell(ctx, serial, "su -c '"+cmd+"'")
}

// Device is one line of `adb devices -l`.
type Device struct {
	Serial string `json:"serial"`
	// State: device, unauthorized, offline, ...
	State string `json:"state"`
	Model string `json:"model"`
	// Emulator: serial emulator-NNNN.
	Emulator bool `json:"emulator"`
}

// Devices lists what adb sees.
func Devices(ctx context.Context) ([]Device, error) {
	out, err := run(ctx, "", "devices", "-l")
	if err != nil {
		return nil, err
	}
	return parseDevices(out), nil
}

func parseDevices(out []byte) []Device {
	var ds []Device
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 || f[0] == "List" || strings.HasPrefix(f[0], "*") {
			continue
		}
		d := Device{Serial: f[0], State: f[1], Emulator: strings.HasPrefix(f[0], "emulator-")}
		for _, kv := range f[2:] {
			if v, ok := strings.CutPrefix(kv, "model:"); ok {
				d.Model = strings.ReplaceAll(v, "_", " ")
			}
		}
		ds = append(ds, d)
	}
	return ds
}

// Package is an installed app.
type Package struct {
	Name    string `json:"name"`
	UID     int    `json:"uid"`
	Running bool   `json:"running"`
	System  bool   `json:"system"`
}

// Packages lists the installed apps, user ones first, running ones marked.
func Packages(ctx context.Context, serial string, withSystem bool) ([]Package, error) {
	user, err := shell(ctx, serial, "pm list packages -3 -U")
	if err != nil {
		return nil, err
	}
	pkgs := parsePackages(user, false)
	if withSystem {
		all, err := shell(ctx, serial, "pm list packages -s -U")
		if err != nil {
			return nil, err
		}
		pkgs = append(pkgs, parsePackages(all, true)...)
	}
	// process names are the package, or package:service
	ps, _ := shell(ctx, serial, "ps -A -o NAME")
	running := map[string]bool{}
	for _, n := range strings.Fields(ps) {
		name, _, _ := strings.Cut(n, ":")
		running[name] = true
	}
	for i := range pkgs {
		pkgs[i].Running = running[pkgs[i].Name]
	}
	sort.SliceStable(pkgs, func(i, j int) bool {
		a, b := pkgs[i], pkgs[j]
		if a.System != b.System {
			return !a.System
		}
		if a.Running != b.Running {
			return a.Running
		}
		return a.Name < b.Name
	})
	return pkgs, nil
}

// "package:com.example uid:10123[,1110123]"
func parsePackages(out string, system bool) []Package {
	var ps []Package
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		name, ok := strings.CutPrefix(f[0], "package:")
		if !ok || name == "" {
			continue
		}
		p := Package{Name: name, UID: -1, System: system}
		for _, kv := range f[1:] {
			if v, ok := strings.CutPrefix(kv, "uid:"); ok {
				v, _, _ = strings.Cut(v, ",")
				p.UID, _ = strconv.Atoi(v)
			}
		}
		ps = append(ps, p)
	}
	return ps
}
