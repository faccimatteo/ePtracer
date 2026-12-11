package android

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/faccimatteo/ePtracer/desktop/internal/tracer"
)

func TestParseDevices(t *testing.T) {
	out := []byte(`List of devices attached
0A1B2C3D4E5F         device usb:3-5 product:lynx model:Pixel_7a device:lynx transport_id:5
emulator-5554          offline transport_id:7
R58M123                unauthorized usb:1-1 transport_id:9

`)
	got := parseDevices(out)
	want := []Device{
		{Serial: "0A1B2C3D4E5F", State: "device", Model: "Pixel 7a"},
		{Serial: "emulator-5554", State: "offline", Emulator: true},
		{Serial: "R58M123", State: "unauthorized"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}
}

func TestParsePackages(t *testing.T) {
	got := parsePackages("package:com.a.b uid:10333,1110333\npackage:hr.x.y uid:10309\n\njunk\n", false)
	if len(got) != 2 || got[0].Name != "com.a.b" || got[0].UID != 10333 || got[1].UID != 10309 {
		t.Fatalf("got %+v", got)
	}
}

func TestArgv(t *testing.T) {
	o := Options{Package: "com.example.bank.test", Intercept: true,
		Proxy: "192.168.0.20:8082", ServerProxy: "127.0.0.1:8090"}
	got, err := o.Argv()
	want := []string{"-a", o.Package, "-I", "192.168.0.20:8082", "--server-proxy", "127.0.0.1:8090", "--json"}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q %v", got, err)
	}
	o = Options{Package: "com.x.y", Syscalls: true, Stacks: true, Intercept: true}
	if got, _ := o.Argv(); strings.Join(got, " ") != "-a com.x.y -S -s -I 127.0.0.1:8080 --json" {
		t.Fatalf("default proxy: %q", got)
	}
	o = Options{Package: "com.x.y", StackOn: " openat, Signals ,"}
	if got, _ := o.Argv(); strings.Join(got, " ") != "-a com.x.y --stack-on openat,signals --json" {
		t.Fatalf("stacks on events alone: %q", got)
	}
	o = Options{Package: "com.x.y", HTTP: true}
	if got, _ := o.Argv(); strings.Join(got, " ") != "-a com.x.y --stack-on http -H --json" {
		t.Fatalf("http alone: %q", got)
	}
	// a proxy on this computer at the bridge's port: adb reverse holds that
	// port on the device, so the bridge takes the next free one
	o = Options{Package: "com.x.y", Intercept: true, Proxy: "127.0.0.1:8082", ServerProxy: "localhost:8083"}
	if got, _ := o.Argv(); strings.Join(got, " ") !=
		"-a com.x.y -I 127.0.0.1:8082 --server-proxy localhost:8083 --bridge-port 8084 --json" {
		t.Fatalf("bridge port clash: %q", got)
	}
	bad := []Options{
		{Package: "com.x.y", StackOn: "openat;reboot"},               // not a list
		{Package: "com.x.y"},                                         // nothing to trace
		{Package: "com.x.y; reboot", Syscalls: true},                 // shell injection
		{Package: "com.x.y", Intercept: true, Proxy: "a'b:1"},        // quote
		{Package: "com.x.y", Intercept: true, Proxy: "host"},         // no port
		{Package: "com.x.y", Intercept: true, ServerProxy: "$(x):1"}, // injection
	}
	for _, b := range bad {
		if _, err := b.Argv(); err == nil {
			t.Errorf("accepted %+v", b)
		}
	}
}

func TestIsLoopback(t *testing.T) {
	for h, want := range map[string]bool{"127.0.0.1": true, "localhost": true, "[::1]": true,
		"192.168.0.20": false, "proxy.lan": false} {
		if isLoopback(h) != want {
			t.Errorf("%s", h)
		}
	}
}

func TestArch(t *testing.T) {
	if a, _ := archOf("arm64-v8a"); a != "aarch64" {
		t.Fatal(a)
	}
	if _, err := archOf("armeabi-v7a"); err == nil {
		t.Fatal("32-bit accepted")
	}
}

// Against a real device: EPTRACER_TEST_SERIAL=<serial> go test ./internal/android
func TestDeviceLive(t *testing.T) {
	serial := os.Getenv("EPTRACER_TEST_SERIAL")
	if serial == "" {
		t.Skip("EPTRACER_TEST_SERIAL not set")
	}
	ctx := context.Background()
	in := Inspect(ctx, serial)
	t.Logf("%+v", in)
	if !in.Root || in.BinaryErr != "" || !in.Supported {
		t.Fatalf("device not ready: %+v", in)
	}
	pk, err := Packages(ctx, serial, false)
	if err != nil || len(pk) == 0 {
		t.Fatalf("packages: %v %d", err, len(pk))
	}
	t.Logf("%d packages, first %+v", len(pk), pk[0])
}

type liveSink struct {
	mu    sync.Mutex
	types map[string]int
	end   chan tracer.End
}

func (s *liveSink) Events(b []json.RawMessage) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range b {
		var ev struct{ Type string }
		json.Unmarshal(r, &ev)
		s.types[ev.Type]++
	}
}
func (s *liveSink) Ended(e tracer.End) { s.end <- e }

// A syscall session on a real device:
// EPTRACER_TEST_SERIAL=<serial> EPTRACER_TEST_PACKAGE=<running app> go test ./internal/android
func TestSessionLive(t *testing.T) {
	serial, pkg := os.Getenv("EPTRACER_TEST_SERIAL"), os.Getenv("EPTRACER_TEST_PACKAGE")
	if serial == "" || pkg == "" {
		t.Skip("EPTRACER_TEST_SERIAL / EPTRACER_TEST_PACKAGE not set")
	}
	if in := Inspect(context.Background(), serial); !in.Supported {
		t.Fatalf("device not ready: %+v", in)
	}
	sk := &liveSink{types: map[string]int{}, end: make(chan tracer.End, 1)}
	s, plan, err := Start(Options{Serial: serial, Package: pkg, Syscalls: true}, sk)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("command: %q", plan.Command)
	// an idle app makes no system call: bring it to the front and scroll
	time.Sleep(2 * time.Second)
	shell(context.Background(), serial, "monkey -p "+pkg+" -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1")
	time.Sleep(2 * time.Second)
	shell(context.Background(), serial, "input swipe 500 1500 500 500 300")
	time.Sleep(2 * time.Second)
	s.Stop()
	var e tracer.End
	select {
	case e = <-sk.end:
	case <-time.After(20 * time.Second):
		t.Fatal("the session did not end after Stop")
	}
	sk.mu.Lock()
	defer sk.mu.Unlock()
	t.Logf("end %+v, events %v", e, sk.types)
	if e.Reason != "stopped" || sk.types["session.start"] != 1 || sk.types["session.stop"] != 1 || sk.types["syscall"] == 0 {
		t.Fatalf("unexpected session: %+v %v", e, sk.types)
	}
	out, _ := rootShell(context.Background(), serial, "pidof eptracer-desktop || echo none")
	if out != "none" {
		t.Fatalf("tracer still running on the device: %s", out)
	}
}

// The port wiring of an intercepting session on a real device: the bridge
// forwarded here, a loopback proxy reversed to the device, both undone at the
// end. No proxy needs to listen.
func TestInterceptWiringLive(t *testing.T) {
	serial, pkg := os.Getenv("EPTRACER_TEST_SERIAL"), os.Getenv("EPTRACER_TEST_PACKAGE")
	if serial == "" || pkg == "" {
		t.Skip("EPTRACER_TEST_SERIAL / EPTRACER_TEST_PACKAGE not set")
	}
	ctx := context.Background()
	if in := Inspect(ctx, serial); !in.Supported {
		t.Fatalf("device not ready: %+v", in)
	}
	sk := &liveSink{types: map[string]int{}, end: make(chan tracer.End, 1)}
	s, plan, err := Start(Options{Serial: serial, Package: pkg, Intercept: true,
		Proxy: "127.0.0.1:18080", ServerProxy: "127.0.0.1:18090"}, sk)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("plan %+v", plan)
	fwd, _ := run(ctx, serial, "forward", "--list")
	rev, _ := run(ctx, serial, "reverse", "--list")
	if plan.Upstream == "" || !strings.Contains(string(fwd), "tcp:"+strings.TrimPrefix(plan.Upstream, "127.0.0.1:")+" tcp:8082") {
		t.Errorf("bridge not forwarded: %q / %s", plan.Upstream, fwd)
	}
	if !strings.Contains(string(rev), "tcp:18080 tcp:18080") || !strings.Contains(string(rev), "tcp:18090 tcp:18090") {
		t.Errorf("proxies not reversed: %s", rev)
	}
	time.Sleep(4 * time.Second)
	s.Stop()
	select {
	case e := <-sk.end:
		t.Logf("end %+v events %v", e.Reason, sk.types)
		if sk.types["session.ready"] != 1 {
			t.Errorf("the session never got ready: %v", sk.types)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the session did not end")
	}
	fwd, _ = run(ctx, serial, "forward", "--list")
	rev, _ = run(ctx, serial, "reverse", "--list")
	if strings.Contains(string(fwd), "tcp:8082") || strings.Contains(string(rev), "18080") || strings.Contains(string(rev), "18090") {
		t.Errorf("mappings left behind: %s / %s", fwd, rev)
	}
}

// Stacks on events through the app's own path: the stacks of the app's file
// opens arrive, as many as its openat events, and the tracer leaves no
// kallsyms copy on the device.
// EPTRACER_TEST_SERIAL=<serial> EPTRACER_TEST_PACKAGE=<app> go test ./internal/android
func TestStackOnLive(t *testing.T) {
	serial, pkg := os.Getenv("EPTRACER_TEST_SERIAL"), os.Getenv("EPTRACER_TEST_PACKAGE")
	if serial == "" || pkg == "" {
		t.Skip("EPTRACER_TEST_SERIAL / EPTRACER_TEST_PACKAGE not set")
	}
	ctx := context.Background()
	if in := Inspect(ctx, serial); !in.Supported {
		t.Fatalf("device not ready: %+v", in)
	}
	sk := &liveSink{types: map[string]int{}, end: make(chan tracer.End, 1)}
	s, plan, err := Start(Options{Serial: serial, Package: pkg, StackOn: "openat,signals"}, sk)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("command: %q", plan.Command)
	shell(ctx, serial, "am force-stop "+pkg)
	time.Sleep(2 * time.Second)
	shell(ctx, serial, "monkey -p "+pkg+" -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1")
	time.Sleep(4 * time.Second)
	s.Stop()
	select {
	case e := <-sk.end:
		t.Logf("end %+v, events %v", e, sk.types)
	case <-time.After(20 * time.Second):
		t.Fatal("the session did not end after Stop")
	}
	sk.mu.Lock()
	defer sk.mu.Unlock()
	if sk.types["stack"] == 0 {
		t.Fatalf("no stack taken on an event: %v", sk.types)
	}
	// the app was restarted: its new process is announced at its uid switch
	// (raw_syscalls fallback where syscalls/* tracepoints are missing)
	if sk.types["process.start"] == 0 {
		t.Errorf("the restarted app was not announced: %v", sk.types)
	}
	if out, _ := rootShell(ctx, serial, "ls /data/local/tmp | grep -c eptracer-kallsyms || true"); out != "0" {
		t.Errorf("kallsyms copies left on the device: %s", out)
	}
}

// Interception through a real proxy, which must have the bridge as its
// upstream (the session logs which address): the app's requests reach the
// proxy and their answers get back.
// EPTRACER_TEST_SERIAL=<serial> EPTRACER_TEST_PACKAGE=<app> EPTRACER_TEST_PROXY=<host:port> go test ./internal/android
func TestInterceptLive(t *testing.T) {
	serial, pkg, proxy := os.Getenv("EPTRACER_TEST_SERIAL"), os.Getenv("EPTRACER_TEST_PACKAGE"), os.Getenv("EPTRACER_TEST_PROXY")
	if serial == "" || pkg == "" || proxy == "" {
		t.Skip("EPTRACER_TEST_SERIAL / EPTRACER_TEST_PACKAGE / EPTRACER_TEST_PROXY not set")
	}
	ctx := context.Background()
	if in := Inspect(ctx, serial); !in.Supported {
		t.Fatalf("device not ready: %+v", in)
	}
	sk := &logSink{liveSink: liveSink{types: map[string]int{}, end: make(chan tracer.End, 1)}}
	s, plan, err := Start(Options{Serial: serial, Package: pkg, Intercept: true, Proxy: proxy}, sk)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("command: %q, upstream %s", plan.Command, plan.Upstream)
	shell(ctx, serial, "am force-stop "+pkg)
	time.Sleep(2 * time.Second)
	shell(ctx, serial, "monkey -p "+pkg+" -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1")
	time.Sleep(8 * time.Second)
	s.Stop()
	select {
	case <-sk.end:
	case <-time.After(20 * time.Second):
		t.Fatal("the session did not end after Stop")
	}
	sk.mu.Lock()
	defer sk.mu.Unlock()
	t.Logf("intercepted %d, queued %d, delivered %d, unreachable %d", sk.intercepted, sk.queued, sk.delivered, sk.unreachable)
	if sk.intercepted == 0 || sk.delivered == 0 {
		t.Fatalf("no request went through the proxy: %v", sk.types)
	}
	if sk.unreachable > 0 {
		t.Errorf("the proxy was unreachable %d times", sk.unreachable)
	}
}

// liveSink, counting what the interception log says
type logSink struct {
	liveSink
	intercepted, queued, delivered, unreachable int
}

func (s *logSink) Events(b []json.RawMessage) {
	s.liveSink.Events(b)
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range b {
		var ev struct{ Type, Msg string }
		json.Unmarshal(r, &ev)
		if ev.Type != "log" {
			continue
		}
		switch {
		case strings.HasPrefix(ev.Msg, "[>] intercept "):
			s.intercepted++
		case strings.Contains(ev.Msg, "queued for the proxy"):
			s.queued++
		case strings.HasPrefix(ev.Msg, "[bridge] ") && strings.Contains(ev.Msg, " delivered ("):
			s.delivered++
		case strings.Contains(ev.Msg, "unreachable"):
			s.unreachable++
		}
	}
}

// An app that is not running is started by the session, once the tracer is
// ready: its new process and its syscalls arrive with nothing done by hand.
// EPTRACER_TEST_SERIAL=<serial> EPTRACER_TEST_PACKAGE=<app> go test ./internal/android
func TestLaunchLive(t *testing.T) {
	serial, pkg := os.Getenv("EPTRACER_TEST_SERIAL"), os.Getenv("EPTRACER_TEST_PACKAGE")
	if serial == "" || pkg == "" {
		t.Skip("EPTRACER_TEST_SERIAL / EPTRACER_TEST_PACKAGE not set")
	}
	ctx := context.Background()
	if in := Inspect(ctx, serial); !in.Supported {
		t.Fatalf("device not ready: %+v", in)
	}
	shell(ctx, serial, "am force-stop "+pkg)
	sk := &launchLogSink{liveSink: liveSink{types: map[string]int{}, end: make(chan tracer.End, 1)}}
	s, _, err := Start(Options{Serial: serial, Package: pkg, Syscalls: true}, sk)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(10 * time.Second)
	s.Stop()
	select {
	case <-sk.end:
	case <-time.After(20 * time.Second):
		t.Fatal("the session did not end after Stop")
	}
	sk.mu.Lock()
	defer sk.mu.Unlock()
	t.Logf("events %v, launch: %q", sk.types, sk.launched)
	if !strings.Contains(sk.launched, "started it") || sk.types["process.start"] == 0 || sk.types["syscall"] == 0 {
		t.Fatalf("the app was not started and traced: %v %q", sk.types, sk.launched)
	}
}

type launchLogSink struct {
	liveSink
	launched string
}

func (s *launchLogSink) Events(b []json.RawMessage) {
	s.liveSink.Events(b)
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range b {
		var ev struct{ Type, Msg string }
		json.Unmarshal(r, &ev)
		if ev.Type == "log" && strings.Contains(ev.Msg, "was not running") {
			s.launched = ev.Msg
		}
	}
}

// The upstream is known before the session: the bridge's port when free here,
// else the next free one, never the proxy's own port.
func TestUpstream(t *testing.T) {
	o := Options{Package: "com.x.y", Intercept: true, Proxy: "127.0.0.1:8080"}
	first := Upstream(o)
	if first == "" {
		t.Skip("no free port near the bridge's")
	}
	l, err := net.Listen("tcp", first)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	next := Upstream(o)
	if next == "" || next == first {
		t.Fatalf("taken %s, got %q", first, next)
	}
	_, port, _ := splitHostPort(next)
	o.Proxy = "127.0.0.1:" + strconv.Itoa(port)
	if got := Upstream(o); got == next {
		t.Fatalf("the proxy's own port %s offered as its upstream", got)
	}
}
