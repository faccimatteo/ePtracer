package android

import (
	"context"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/faccimatteo/ePtracer/desktop/internal/tracer"
)

// DefaultBridgePort is ePtracer's default --bridge-port on the device, used
// unless a proxy on this computer has that port (see bridgePort).
const DefaultBridgePort = 8082

// Options is what the user picked for an Android session.
type Options struct {
	Serial  string `json:"serial"`
	Package string `json:"package"`

	Syscalls bool `json:"syscalls"`
	Stacks   bool `json:"stacks"`
	// StackOn: --stack-on, see tracer.DefaultStackOn
	StackOn string `json:"stackOn"`
	// HTTP: -H, the app's HTTP requests and responses read inside it
	HTTP bool `json:"http"`

	// Intercept: -I, the app's HTTP(S) traffic through Proxy (HOST:PORT).
	// A proxy on this computer's loopback is reached with adb reverse.
	Intercept bool   `json:"intercept"`
	Proxy     string `json:"proxy"`
	// ServerProxy: --server-proxy, for servers only that proxy can reach.
	ServerProxy string `json:"serverProxy"`
	// UpstreamPort: the port on this computer's loopback the device's bridge
	// is forwarded to, the proxy's upstream. The user sets it in the proxy
	// before the session starts (see Upstream); 0: any free one.
	UpstreamPort int `json:"upstreamPort"`
}

// Plan is how the ports were wired, for the UI to tell the user.
type Plan struct {
	// Upstream is what to set as the proxy's upstream proxy (the device's
	// bridge, forwarded to this computer), when intercepting.
	Upstream string `json:"upstream,omitempty"`
	// Reversed: device ports mapped to this computer (loopback proxies).
	Reversed []int    `json:"reversed,omitempty"`
	Command  []string `json:"command"`
}

var (
	rePackage  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$`)
	reHostPort = regexp.MustCompile(`^(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+):([0-9]{1,5})$`)
)

// splitHostPort validates HOST:PORT. Only plain host names and addresses:
// the value ends up in a remote shell command line.
func splitHostPort(s string) (string, int, error) {
	m := reHostPort.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return "", 0, fmt.Errorf("%q is not HOST:PORT", s)
	}
	port, _ := strconv.Atoi(m[2])
	if port <= 0 || port > 65535 {
		return "", 0, fmt.Errorf("bad port in %q", s)
	}
	return m[1], port, nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

// bridgePort is the device port of ePtracer's bridge, the proxy's upstream:
// DefaultBridgePort, unless a proxy on this computer uses that port too. adb
// reverse holds that port on the device for the proxy, so the bridge could not
// listen there, and the proxy's upstream would lead back to the proxy itself.
func (o Options) bridgePort() int {
	taken := map[int]bool{}
	for _, ep := range []string{o.Proxy, o.ServerProxy} {
		if host, port, err := splitHostPort(ep); err == nil && isLoopback(host) {
			taken[port] = true
		}
	}
	p := DefaultBridgePort
	for taken[p] {
		p++
	}
	return p
}

// Upstream is the address the proxy must use as its upstream proxy for these
// options, known before the session starts so the user sets it first: the
// bridge's port when it is free on this computer (the same every session, so
// the proxy keeps its setting), else the next free one. Start forwards it
// when given back as UpstreamPort.
func Upstream(o Options) string {
	taken := map[int]bool{}
	for _, ep := range []string{o.Proxy, o.ServerProxy} {
		if _, port, err := splitHostPort(ep); err == nil {
			taken[port] = true
		}
	}
	for p := o.bridgePort(); p < o.bridgePort()+100 && p <= 65535; p++ {
		if taken[p] {
			continue
		}
		if l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p)); err == nil {
			l.Close()
			return fmt.Sprintf("127.0.0.1:%d", p)
		}
	}
	return ""
}

// Argv is ePtracer's command line on the device (after the binary).
func (o Options) Argv() ([]string, error) {
	if !rePackage.MatchString(o.Package) {
		return nil, fmt.Errorf("%q is not a package name", o.Package)
	}
	stackOn, err := tracer.StackOnArgs(o.StackOn)
	if err != nil {
		return nil, err
	}
	if !o.Syscalls && !o.Stacks && stackOn == nil && !o.Intercept && !o.HTTP {
		return nil, errors.New("pick at least one of system calls, stack traces and traffic")
	}
	argv := []string{"-a", o.Package}
	if o.Syscalls {
		argv = append(argv, "-S")
	}
	if o.Stacks {
		argv = append(argv, "-s")
	}
	argv = append(argv, tracer.StackOnHTTP(stackOn, o.HTTP)...)
	if o.HTTP {
		argv = append(argv, "-H")
	}
	if o.Intercept {
		proxy := strings.TrimSpace(o.Proxy)
		if proxy == "" {
			proxy = "127.0.0.1:8080"
		}
		if _, _, err := splitHostPort(proxy); err != nil {
			return nil, fmt.Errorf("proxy: %w", err)
		}
		argv = append(argv, "-I", proxy)
		if sp := strings.TrimSpace(o.ServerProxy); sp != "" {
			if _, _, err := splitHostPort(sp); err != nil {
				return nil, fmt.Errorf("server proxy: %w", err)
			}
			argv = append(argv, "--server-proxy", sp)
		}
		if bp := o.bridgePort(); bp != DefaultBridgePort {
			argv = append(argv, "--bridge-port", strconv.Itoa(bp))
		}
	}
	return append(argv, "--json"), nil
}

// ports is what a session set up with adb, undone when it ends.
type ports struct {
	serial   string
	forward  string // "tcp:NNNN" on this computer
	reversed []string
	once     sync.Once
}

func (p *ports) undo() {
	p.once.Do(func() {
		ctx := context.Background()
		if p.forward != "" {
			run(ctx, p.serial, "forward", "--remove", p.forward)
		}
		for _, r := range p.reversed {
			run(ctx, p.serial, "reverse", "--remove", r)
		}
	})
}

// wire sets up the adb port mappings an intercepting session needs.
func wire(ctx context.Context, o Options, p *ports, plan *Plan) error {
	// a proxy on this computer's loopback: the device reaches it by the
	// same address through adb reverse
	existing, _ := run(ctx, o.Serial, "reverse", "--list")
	for _, ep := range []string{o.Proxy, o.ServerProxy} {
		if strings.TrimSpace(ep) == "" {
			continue
		}
		host, port, err := splitHostPort(ep)
		if err != nil || !isLoopback(host) {
			continue
		}
		spec := "tcp:" + strconv.Itoa(port)
		if strings.Contains(string(existing), spec+" "+spec) {
			plan.Reversed = append(plan.Reversed, port) // someone else's, left alone
			continue
		}
		if _, err := run(ctx, o.Serial, "reverse", spec, spec); err != nil {
			return err
		}
		p.reversed = append(p.reversed, spec)
		plan.Reversed = append(plan.Reversed, port)
	}

	// the device's bridge, for the proxy's upstream: the same port here
	// when it is free, any free one otherwise
	bridge := o.bridgePort()
	local := "tcp:0"
	if o.UpstreamPort > 0 {
		// the port the user already set in the proxy: that one, or nothing
		if o.UpstreamPort > 65535 {
			return fmt.Errorf("upstream port %d is not a port", o.UpstreamPort)
		}
		l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", o.UpstreamPort))
		if err != nil {
			return fmt.Errorf("127.0.0.1:%d, the upstream set in your proxy, is now taken by "+
				"another program: go back, and set the new address in the proxy", o.UpstreamPort)
		}
		l.Close()
		local = "tcp:" + strconv.Itoa(o.UpstreamPort)
	} else if l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", bridge)); err == nil {
		l.Close()
		local = "tcp:" + strconv.Itoa(bridge)
	}
	out, err := run(ctx, o.Serial, "forward", local, "tcp:"+strconv.Itoa(bridge))
	if err != nil {
		return err
	}
	if local == "tcp:0" {
		local = "tcp:" + strings.TrimSpace(string(out))
	}
	p.forward = local
	plan.Upstream = "127.0.0.1:" + strings.TrimPrefix(local, "tcp:")
	return nil
}

// Start runs a session on the device. The binary must have been installed by
// Inspect.
func Start(o Options, sink tracer.Sink) (*tracer.Session, Plan, error) {
	var plan Plan
	argv, err := o.Argv()
	if err != nil {
		return nil, plan, err
	}
	adb, err := Adb()
	if err != nil {
		return nil, plan, err
	}
	ctx := context.Background()
	p := &ports{serial: o.Serial}
	if o.Intercept {
		if err := wire(ctx, o, p, &plan); err != nil {
			p.undo()
			return nil, plan, err
		}
	}

	remote := RemoteBinary + " " + strings.Join(argv, " ")
	full := []string{adb, "-s", o.Serial, "shell", "su -c '" + remote + "'"}
	plan.Command = []string{"adb", "-s", o.Serial, "shell", "su", "-c", remote}

	hooks := tracer.Hooks{
		// stdin EOF reaches the tracer through adb; SIGINT is the fallback,
		// sent only to an ePtracer, in case the pid was reused
		Stop: func(pid int) {
			if pid <= 0 {
				return
			}
			time.Sleep(3 * time.Second)
			ps := strconv.Itoa(pid)
			rootShell(context.Background(), o.Serial,
				"case $(cat /proc/"+ps+"/comm 2>/dev/null) in eptracer*) kill -INT "+ps+";; esac")
		},
		Ended: p.undo,
	}
	// an app not running is started once the tracer is ready
	s, err := tracer.StartCommand(full, newLaunchSink(sink, o.Serial, o.Package), hooks)
	if err != nil {
		p.undo()
		return nil, plan, err
	}
	return s, plan, nil
}
