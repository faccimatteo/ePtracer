package tracer

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Options is what the user picked. Only the local modes for now.
type Options struct {
	// Target is "pid" (attach to a running process) or "program" (spawn one).
	Target  string   `json:"target"`
	PID     int      `json:"pid"`
	Program string   `json:"program"`
	Args    []string `json:"args"`

	Syscalls    bool `json:"syscalls"`
	Stacks      bool `json:"stacks"`
	FollowForks bool `json:"followForks"`
	// HTTP: -H, the HTTP requests and responses, TLS included, read inside
	// the process (http.message events)
	HTTP bool `json:"http"`
	// StackOn: the stack at each of these events (--stack-on), e.g.
	// "openat,execve,signals". Empty: none.
	StackOn string `json:"stackOn"`
}

// DefaultStackOn is what "stacks on events" means when nothing else is said:
// the actions worth knowing the origin of in a program one does not know.
const DefaultStackOn = "openat,execve,mprotect,memfd_create,ptrace,connect,signals"

var reStackOn = regexp.MustCompile(`^[a-z0-9_]+(,[a-z0-9_]+)*$`)

// StackOnArgs is --stack-on for a list typed by the user, spaces allowed.
func StackOnArgs(list string) ([]string, error) {
	l := strings.ToLower(strings.Join(strings.Fields(list), ""))
	l = strings.Trim(l, ",")
	if l == "" {
		return nil, nil
	}
	if !reStackOn.MatchString(l) {
		return nil, fmt.Errorf("stacks on events: %q is not a comma separated list of system calls", list)
	}
	return []string{"--stack-on", l}, nil
}

// StackOnHTTP adds "http" to a --stack-on argument when HTTP is recorded: the
// stack of the code that sent each request, which is what the HTTP view shows
// as where it came from. It costs one stack per request.
func StackOnHTTP(stackOn []string, http bool) []string {
	if !http {
		return stackOn
	}
	if stackOn == nil {
		return []string{"--stack-on", "http"}
	}
	for _, s := range strings.Split(stackOn[1], ",") {
		if s == "http" {
			return stackOn
		}
	}
	return []string{stackOn[0], stackOn[1] + ",http"}
}

// Argv turns the options into ePtracer's command line (without the binary).
func (o Options) Argv() ([]string, error) {
	var argv []string
	switch o.Target {
	case "pid":
		if o.PID <= 0 {
			return nil, errors.New("no process selected")
		}
		argv = append(argv, "-P", strconv.Itoa(o.PID))
	case "program":
		prog := strings.TrimSpace(o.Program)
		if prog == "" {
			return nil, errors.New("no program given")
		}
		// pkexec runs with a minimal PATH: resolve the program here
		abs, err := exec.LookPath(prog)
		if err != nil {
			return nil, fmt.Errorf("program %q not found", prog)
		}
		if abs, err = filepath.Abs(abs); err != nil {
			return nil, err
		}
		// ePtracer splits -p on spaces, so no argument may hold one
		parts := []string{abs}
		for _, a := range o.Args {
			if a == "" {
				continue
			}
			if strings.ContainsAny(a, " \t\n") {
				return nil, fmt.Errorf("argument %q contains a space, which ePtracer cannot pass on yet", a)
			}
			parts = append(parts, a)
		}
		if strings.ContainsAny(abs, " \t\n") {
			return nil, fmt.Errorf("the program path %q contains a space, which ePtracer cannot run yet", abs)
		}
		argv = append(argv, "-p", strings.Join(parts, " "))
	default:
		return nil, fmt.Errorf("unknown target kind %q", o.Target)
	}
	stackOn, err := StackOnArgs(o.StackOn)
	if err != nil {
		return nil, err
	}
	if !o.Syscalls && !o.Stacks && stackOn == nil && !o.HTTP {
		return nil, errors.New("pick at least one of system calls, stack traces and HTTP")
	}
	if o.Syscalls {
		argv = append(argv, "-S")
	}
	if o.Stacks {
		argv = append(argv, "-s")
	}
	argv = append(argv, StackOnHTTP(stackOn, o.HTTP)...)
	if o.HTTP {
		argv = append(argv, "-H")
	}
	if o.FollowForks {
		argv = append(argv, "-F")
	}
	return append(argv, "--json"), nil
}

// End is how a session finished.
type End struct {
	// Reason: "stopped" (the user stopped it), "exited" (the tracer ended on
	// its own: target gone, error), "auth_dismissed" (the password dialog was
	// closed or the password was wrong), "not_authorized", "start_failed".
	Reason string `json:"reason"`
	// StopReason is the session.stop reason from the tracer, when it got there.
	StopReason string `json:"stopReason,omitempty"`
	ExitCode   int    `json:"exitCode"`
	// Stderr is the tail of the tracer's (or pkexec's) error output.
	Stderr  string `json:"stderr,omitempty"`
	Message string `json:"message,omitempty"`
}

// Sink receives a session's output. Calls come from the session's goroutines,
// one at a time.
type Sink interface {
	// Events is a batch of NDJSON events, each a complete JSON object.
	Events(batch []json.RawMessage)
	Ended(End)
}

// Session is one running ePtracer.
type Session struct {
	Command []string // what was run, for display

	cmd     *exec.Cmd
	stdin   io.WriteCloser
	sink    Sink
	stopped chan struct{}
	stopOne sync.Once
	done    chan struct{}

	// Hooks, for a tracer that is not a local child (Android over adb).
	hooks Hooks

	mu         sync.Mutex
	stopReason string
	sawStart   bool
	tracerPID  int
}

// Hooks adapt a session to where the tracer runs.
type Hooks struct {
	// Stop is called (in its own goroutine) when the user stops the session,
	// with the tracer's pid from session.start (0 when not known yet). For a
	// local tracer closing stdin is enough; over adb it may not reach it.
	Stop func(tracerPID int)
	// Ended is called once the session is over, before the sink hears of
	// it: to remove port forwards and the like.
	Ended func()
}

const (
	flushEvery  = 100 * time.Millisecond
	flushEvents = 1000
	stderrKeep  = 8 * 1024
)

// Start runs ePtracer with the options, through pkexec unless the app is
// root already.
func Start(opts Options, sink Sink) (*Session, error) {
	bin, err := Locate()
	if err != nil {
		return nil, err
	}
	argv, err := opts.Argv()
	if err != nil {
		return nil, err
	}
	full := append([]string{bin}, argv...)
	switch detectElevation().Mode {
	case "root":
	case "pkexec":
		full = append([]string{"pkexec"}, full...)
	default:
		return nil, errors.New("no way to get root: pkexec is not installed. Run " +
			"`sudo " + strings.Join(full, " ") + "` in a terminal instead")
	}

	return start(full, sink, Hooks{})
}

// StartCommand runs a full command line that ends in an ePtracer --json, such
// as an `adb shell su -c ...`.
func StartCommand(full []string, sink Sink, hooks Hooks) (*Session, error) {
	return start(full, sink, hooks)
}

// start runs a full command line (tests use it with a fake tracer).
func start(full []string, sink Sink, hooks Hooks) (*Session, error) {
	var err error
	s := &Session{
		Command: full,
		cmd:     exec.Command(full[0], full[1:]...),
		sink:    sink,
		hooks:   hooks,
		stopped: make(chan struct{}),
		done:    make(chan struct{}),
	}
	// closing this pipe is how a session stops: the tracer runs as root and
	// cannot be signalled from here, but it ends on stdin EOF in --json mode
	if s.stdin, err = s.cmd.StdinPipe(); err != nil {
		return nil, err
	}
	stdout, err := s.cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	stderr := &tailBuffer{max: stderrKeep}
	s.cmd.Stderr = stderr
	// own process group: a Ctrl-C in the terminal running the app must not
	// reach the tracer before the app had a chance to stop it cleanly
	s.cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := s.cmd.Start(); err != nil {
		return nil, err
	}

	readDone := make(chan struct{})
	go func() {
		s.read(stdout)
		close(readDone)
	}()
	go func() {
		<-readDone
		werr := s.cmd.Wait()
		e := s.end(werr, stderr.String())
		if s.hooks.Ended != nil {
			s.hooks.Ended()
		}
		s.sink.Ended(e)
		close(s.done)
	}()
	return s, nil
}

// Stop asks the tracer to stop and returns at once; Ended follows.
func (s *Session) Stop() {
	s.stopOne.Do(func() {
		close(s.stopped)
		s.stdin.Close()
		if s.hooks.Stop != nil {
			s.mu.Lock()
			pid := s.tracerPID
			s.mu.Unlock()
			go s.hooks.Stop(pid)
		}
		go func() {
			select {
			case <-s.done:
			case <-time.After(15 * time.Second):
				// root app: we may signal it. Under pkexec this fails
				// (EPERM) and the session is reported as stuck by the UI.
				_ = s.cmd.Process.Signal(syscall.SIGINT)
			}
		}()
	})
}

// Done is closed once the session has ended and Ended was called.
func (s *Session) Done() <-chan struct{} { return s.done }

func (s *Session) read(r io.Reader) {
	br := bufio.NewReaderSize(r, 256*1024)
	lines := make(chan []byte, 4096)
	go func() {
		defer close(lines)
		for {
			line, err := br.ReadBytes('\n')
			if len(bytes.TrimSpace(line)) > 0 {
				lines <- line
			}
			if err != nil {
				return
			}
		}
	}()

	var batch []json.RawMessage
	tick := time.NewTicker(flushEvery)
	defer tick.Stop()
	flush := func() {
		if len(batch) > 0 {
			s.sink.Events(batch)
			batch = nil
		}
	}
	for {
		select {
		case line, ok := <-lines:
			if !ok {
				flush()
				return
			}
			line = bytes.TrimSpace(line)
			if !json.Valid(line) {
				continue
			}
			s.note(line)
			batch = append(batch, json.RawMessage(line))
			if len(batch) >= flushEvents {
				flush()
			}
		case <-tick.C:
			flush()
		}
	}
}

// note keeps what End needs from the session events.
func (s *Session) note(line []byte) {
	if !bytes.Contains(line, []byte(`"session.`)) {
		return
	}
	var ev struct {
		Type      string `json:"type"`
		Reason    string `json:"reason"`
		TracerPID int    `json:"tracer_pid"`
	}
	if json.Unmarshal(line, &ev) != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	switch ev.Type {
	case "session.start":
		s.sawStart = true
		s.tracerPID = ev.TracerPID
	case "session.stop":
		s.stopReason = ev.Reason
	}
}

func (s *Session) end(werr error, stderr string) End {
	s.mu.Lock()
	e := End{StopReason: s.stopReason, Stderr: strings.TrimSpace(stderr)}
	sawStart := s.sawStart
	s.mu.Unlock()

	var xe *exec.ExitError
	if errors.As(werr, &xe) {
		e.ExitCode = xe.ExitCode()
	} else if werr != nil {
		e.ExitCode = -1
		e.Message = werr.Error()
	}
	select {
	case <-s.stopped:
		e.Reason = "stopped"
		return e
	default:
	}
	// pkexec's own exit codes, only when the tracer never started
	if !sawStart && s.cmd.Args[0] == "pkexec" {
		switch e.ExitCode {
		case 126:
			e.Reason = "auth_dismissed"
			e.Message = "authentication was cancelled or failed"
			return e
		case 127:
			e.Reason = "not_authorized"
			e.Message = "not authorized to run ePtracer as root"
			return e
		}
	}
	if !sawStart {
		e.Reason = "start_failed"
		if e.Message == "" {
			e.Message = "ePtracer exited before tracing started"
		}
		return e
	}
	e.Reason = "exited"
	return e
}

// tailBuffer keeps the last max bytes written to it.
type tailBuffer struct {
	mu  sync.Mutex
	buf []byte
	max int
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.buf = append(t.buf, p...)
	if len(t.buf) > t.max {
		t.buf = append([]byte(nil), t.buf[len(t.buf)-t.max:]...)
	}
	return len(p), nil
}

func (t *tailBuffer) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return string(t.buf)
}
