package tracer

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/faccimatteo/ePtracer/desktop/internal/osproc"
)

func TestArgv(t *testing.T) {
	sh, err := filepath.Abs("/bin/sh")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		o    Options
		want []string
		err  string
	}{
		{"pid", Options{Target: "pid", PID: 42, Syscalls: true}, []string{"-P", "42", "-S", "--json"}, ""},
		{"all", Options{Target: "pid", PID: 1, Syscalls: true, Stacks: true, FollowForks: true},
			[]string{"-P", "1", "-S", "-s", "-F", "--json"}, ""},
		{"program", Options{Target: "program", Program: "/bin/sh", Args: []string{"-c", "true"}, Stacks: true},
			[]string{"-p", sh + " -c true", "-s", "--json"}, ""},
		{"stack on", Options{Target: "pid", PID: 7, Syscalls: true, StackOn: "openat, ptrace,signals"},
			[]string{"-P", "7", "-S", "--stack-on", "openat,ptrace,signals", "--json"}, ""},
		{"stack on alone", Options{Target: "pid", PID: 7, StackOn: DefaultStackOn},
			[]string{"-P", "7", "--stack-on", DefaultStackOn, "--json"}, ""},
		{"http alone", Options{Target: "pid", PID: 7, HTTP: true}, []string{"-P", "7", "--stack-on", "http", "-H", "--json"}, ""},
		{"http and stacks on events", Options{Target: "pid", PID: 7, HTTP: true, StackOn: "openat, connect"},
			[]string{"-P", "7", "--stack-on", "openat,connect,http", "-H", "--json"}, ""},
		{"http already asked for", Options{Target: "pid", PID: 7, HTTP: true, StackOn: "http"},
			[]string{"-P", "7", "--stack-on", "http", "-H", "--json"}, ""},
		{"http with children", Options{Target: "pid", PID: 7, Syscalls: true, HTTP: true, FollowForks: true},
			[]string{"-P", "7", "-S", "--stack-on", "http", "-H", "-F", "--json"}, ""},
		{"stack on injection", Options{Target: "pid", PID: 7, StackOn: "openat -s"}, nil, "not a comma"},
		{"no pid", Options{Target: "pid", Syscalls: true}, nil, "no process"},
		{"no mode", Options{Target: "pid", PID: 1}, nil, "at least one"},
		{"space", Options{Target: "program", Program: "/bin/sh", Args: []string{"a b"}, Syscalls: true}, nil, "space"},
		{"missing", Options{Target: "program", Program: "/nonexistent/x", Syscalls: true}, nil, "not found"},
	}
	for _, c := range cases {
		if c.o.Target == "program" && !osproc.LocalTracing() && c.name != "missing" {
			continue // a program to start is a local session: Linux only
		}
		got, err := c.o.Argv()
		if c.err != "" {
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("%s: error %v, want %q", c.name, err, c.err)
			}
			continue
		}
		if err != nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %q, %v; want %q", c.name, got, err, c.want)
		}
	}
}

func TestParseCheck(t *testing.T) {
	out := `{"v":1,"seq":1,"ts":1,"type":"check","name":"kernel","status":"ok","detail":"7.0"}
{"v":1,"seq":2,"ts":1,"type":"check","name":"privileges","status":"fail","detail":"euid 1000"}
{"v":1,"seq":3,"ts":1,"type":"check.summary","supported":false,"failures":1,"warnings":0,"complete":false}
`
	items, ok, complete := parseCheck([]byte(out), false)
	if len(items) != 2 || !ok || complete {
		t.Fatalf("unprivileged: %v %v %v", items, ok, complete)
	}
	if _, ok, _ := parseCheck([]byte(out), true); ok {
		t.Fatal("as root a privileges failure is a failure")
	}
	bad := strings.Replace(out, `"kernel","status":"ok"`, `"kernel","status":"fail"`, 1)
	if _, ok, _ := parseCheck([]byte(bad), false); ok {
		t.Fatal("kernel failure must not be supported")
	}
}

type recSink struct {
	mu     sync.Mutex
	events []json.RawMessage
	end    *End
	ended  chan struct{}
}

func (r *recSink) Events(b []json.RawMessage) {
	r.mu.Lock()
	r.events = append(r.events, b...)
	r.mu.Unlock()
}
func (r *recSink) Ended(e End) { r.end = &e; close(r.ended) }

// TestHelperProcess is the fake tracer the session tests run: this test
// binary again, so that they need no shell and run on every OS.
func TestHelperProcess(t *testing.T) {
	switch os.Getenv("EPTRACER_TEST_HELPER") {
	case "fake":
		// a few events, then wait for stdin EOF like --json does
		fmt.Println(`{"v":1,"seq":1,"ts":1,"type":"session.start"}`)
		fmt.Println(`not json`)
		fmt.Println(`{"v":1,"seq":2,"ts":2,"type":"syscall","name":"openat"}`)
		io.Copy(io.Discard, os.Stdin)
		fmt.Println(`{"v":1,"seq":3,"ts":3,"type":"session.stop","reason":"stdin"}`)
		os.Exit(0)
	case "boom":
		fmt.Fprintln(os.Stderr, "boom")
		os.Exit(1)
	}
}

// helper is the command line of the fake tracer in the given mode.
func helper(t *testing.T, mode string) []string {
	t.Setenv("EPTRACER_TEST_HELPER", mode)
	return []string{os.Args[0], "-test.run=^TestHelperProcess$"}
}

func TestSessionStopOnStdinEOF(t *testing.T) {
	r := &recSink{ended: make(chan struct{})}
	s, err := start(helper(t, "fake"), r, Hooks{})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	s.Stop()
	select {
	case <-r.ended:
	case <-time.After(5 * time.Second):
		t.Fatal("session did not end after stdin was closed")
	}
	if r.end.Reason != "stopped" || r.end.StopReason != "stdin" {
		t.Fatalf("end %+v", *r.end)
	}
	if len(r.events) != 3 {
		t.Fatalf("want 3 valid events, got %d: %s", len(r.events), r.events)
	}
}

func TestSessionStartFailed(t *testing.T) {
	r := &recSink{ended: make(chan struct{})}
	if _, err := start(helper(t, "boom"), r, Hooks{}); err != nil {
		t.Fatal(err)
	}
	<-r.ended
	if r.end.Reason != "start_failed" || r.end.Stderr != "boom" || r.end.ExitCode != 1 {
		t.Fatalf("end %+v", *r.end)
	}
}

func TestListProcesses(t *testing.T) {
	if !osproc.LocalTracing() {
		if _, err := ListProcesses(); !errors.Is(err, ErrNoLocal) {
			t.Fatalf("want ErrNoLocal off Linux, got %v", err)
		}
		return
	}
	ps, err := ListProcesses()
	if err != nil {
		t.Fatal(err)
	}
	if len(ps) == 0 || !ps[0].Mine {
		t.Fatalf("expected own processes first, got %d", len(ps))
	}
	for _, p := range ps {
		if p.PID == os.Getpid() {
			t.Fatal("own process listed")
		}
	}
}
