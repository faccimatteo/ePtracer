package tracer

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/faccimatteo/ePtracer/desktop/internal/osproc"
)

// CheckItem is one line of `eptracer --check`.
type CheckItem struct {
	Name   string `json:"name"`
	Status string `json:"status"` // ok, warn, fail
	Detail string `json:"detail"`
}

// Elevation says how a session gets the privileges ePtracer needs.
type Elevation struct {
	// Mode is "root" (the app already runs as root), "pkexec", or "none".
	Mode string `json:"mode"`
	// AgentHint is set when pkexec is there but may have no agent to ask
	// for the password (no graphical session).
	AgentHint string `json:"agentHint,omitempty"`
	// Manual is a command line to run by hand when Mode is "none".
	Manual string `json:"manual,omitempty"`
}

// Preflight is what the app shows before the first session.
type Preflight struct {
	Binary    string      `json:"binary"`
	BinaryErr string      `json:"binaryErr,omitempty"`
	Items     []CheckItem `json:"items"`
	// Supported: nothing failed apart from privileges, which elevation
	// provides. Complete is false since the unprivileged check cannot load
	// BPF programs: the session itself is the final word.
	Supported bool      `json:"supported"`
	Complete  bool      `json:"complete"`
	Elevation Elevation `json:"elevation"`
}

// RunPreflight runs `eptracer --check --json` unprivileged, so that it never
// asks for a password, and works out how sessions will be elevated.
func RunPreflight(ctx context.Context) Preflight {
	var pf Preflight
	if !osproc.LocalTracing() {
		pf.BinaryErr = ErrNoLocal.Error()
		pf.Elevation = Elevation{Mode: "none"}
		return pf
	}
	pf.Elevation = detectElevation()

	bin, err := Locate()
	if err != nil {
		pf.BinaryErr = err.Error()
		return pf
	}
	pf.Binary = bin
	if pf.Elevation.Mode == "none" {
		pf.Elevation.Manual = "sudo " + bin + " --json ..."
	}

	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "--check", "--json")
	out, _ := cmd.Output() // exit 1 = not supported, the events say why
	pf.Items, pf.Supported, pf.Complete = parseCheck(out, os.Geteuid() == 0)
	if len(pf.Items) == 0 {
		pf.BinaryErr = "the binary did not answer --check --json (too old?)"
	}
	return pf
}

func parseCheck(out []byte, root bool) (items []CheckItem, supported, complete bool) {
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	supported = true
	for sc.Scan() {
		var ev struct {
			Type     string `json:"type"`
			Complete bool   `json:"complete"`
			CheckItem
		}
		if json.Unmarshal(sc.Bytes(), &ev) != nil {
			continue
		}
		switch ev.Type {
		case "check":
			items = append(items, ev.CheckItem)
			// privileges are what pkexec is for
			if ev.Status == "fail" && !(ev.Name == "privileges" && !root) {
				supported = false
			}
		case "check.summary":
			complete = ev.Complete
		}
	}
	if len(items) == 0 {
		supported = false
	}
	return
}

func detectElevation() Elevation {
	if os.Geteuid() == 0 {
		return Elevation{Mode: "root"}
	}
	if _, err := exec.LookPath("pkexec"); err != nil {
		return Elevation{Mode: "none"}
	}
	e := Elevation{Mode: "pkexec"}
	if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
		e.AgentHint = "no graphical session: pkexec may have no agent to ask for the password"
	} else if !polkitAgentRunning() {
		e.AgentHint = "no polkit authentication agent seems to be running"
	}
	return e
}

// polkitAgentRunning looks for a known agent process. A guess: an unknown
// agent is fine, so only a definite "none of them" is reported.
func polkitAgentRunning() bool {
	known := []string{"polkit-gnome-au", "polkit-kde-auth", "polkit-mate-aut",
		"lxpolkit", "lxqt-policykit", "xfce-polkit", "gnome-shell", "plasmashell",
		"hyprpolkitagent", "polkit-agent-he", "mate-polkit", "cinnamon"}
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return true
	}
	for _, e := range ents {
		b, err := os.ReadFile("/proc/" + e.Name() + "/comm")
		if err != nil {
			continue
		}
		comm := strings.TrimSpace(string(b))
		for _, k := range known {
			if strings.HasPrefix(comm, k) {
				return true
			}
		}
	}
	return false
}
