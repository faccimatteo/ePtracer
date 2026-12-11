package tracer

import (
	"bytes"
	"os"
	"os/user"
	"sort"
	"strconv"
	"strings"

	"github.com/faccimatteo/ePtracer/desktop/internal/deskicon"
	"github.com/faccimatteo/ePtracer/desktop/internal/osproc"
)

// Process is one row of the process picker.
type Process struct {
	PID     int    `json:"pid"`
	PPID    int    `json:"ppid"`
	Comm    string `json:"comm"`
	Cmdline string `json:"cmdline"`
	Exe     string `json:"exe,omitempty"`
	User    string `json:"user"`
	UID     int    `json:"uid"`
	// Mine: run by the user of the app, the usual thing to trace.
	Mine bool `json:"mine"`
	// Icon: the icon file of the application it belongs to, for App.Icons;
	// "" when none is known.
	Icon string `json:"icon,omitempty"`
}

// ListProcesses reads /proc. Kernel threads (no command line) are left out,
// and so is the app's own process tree, which is never what one wants to trace.
func ListProcesses() ([]Process, error) {
	if !osproc.LocalTracing() {
		return nil, ErrNoLocal
	}
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	self := os.Getpid()
	me := os.Getuid()
	users := map[int]string{}
	var out []Process
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == self {
			continue
		}
		p, ok := readProcess(pid)
		if !ok {
			continue
		}
		if p.PPID == self {
			continue
		}
		name, seen := users[p.UID]
		if !seen {
			name = strconv.Itoa(p.UID)
			if u, err := user.LookupId(name); err == nil {
				name = u.Username
			}
			users[p.UID] = name
		}
		p.User = name
		p.Mine = p.UID == me
		p.Icon = deskicon.For(p.PID, p.Exe, p.Comm, p.Cmdline)
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Mine != out[j].Mine {
			return out[i].Mine
		}
		return out[i].PID > out[j].PID
	})
	return out, nil
}

func readProcess(pid int) (Process, bool) {
	dir := "/proc/" + strconv.Itoa(pid)
	cmd, err := os.ReadFile(dir + "/cmdline")
	if err != nil || len(cmd) == 0 {
		return Process{}, false // gone, or a kernel thread
	}
	status, err := os.ReadFile(dir + "/status")
	if err != nil {
		return Process{}, false
	}
	p := Process{PID: pid, UID: -1}
	for _, line := range strings.Split(string(status), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch k {
		case "Name":
			p.Comm = v
		case "PPid":
			p.PPID, _ = strconv.Atoi(v)
		case "Uid":
			if f := strings.Fields(v); len(f) > 0 {
				p.UID, _ = strconv.Atoi(f[0])
			}
		}
	}
	p.Cmdline = strings.TrimSpace(string(bytes.ReplaceAll(bytes.TrimRight(cmd, "\x00"), []byte{0}, []byte{' '})))
	if exe, err := os.Readlink(dir + "/exe"); err == nil {
		p.Exe = exe
	}
	return p, true
}
