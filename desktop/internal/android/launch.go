package android

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/faccimatteo/ePtracer/desktop/internal/tracer"
)

// launchSink starts the app once the tracer is ready, when it is not running:
// tracing an app nobody opened would show nothing. Started after
// session.ready, so the app's first instructions are traced too.
type launchSink struct {
	inner   tracer.Sink
	serial  string
	pkg     string
	mu      sync.Mutex // inner is fed from the session and from the launch
	once    sync.Once
	seq     int64 // own log events: negative, apart from the tracer's
	running func(ctx context.Context) bool
	launch  func(ctx context.Context) (string, error)
}

var readyMark = []byte(`"type":"session.ready"`)

func newLaunchSink(inner tracer.Sink, serial, pkg string) *launchSink {
	s := &launchSink{inner: inner, serial: serial, pkg: pkg}
	s.running = func(ctx context.Context) bool {
		out, _ := shell(ctx, serial, "pidof "+pkg)
		return strings.TrimSpace(out) != ""
	}
	s.launch = func(ctx context.Context) (string, error) {
		return shell(ctx, serial, "monkey -p "+pkg+" -c android.intent.category.LAUNCHER 1 2>&1")
	}
	return s
}

func (s *launchSink) Events(b []json.RawMessage) {
	s.mu.Lock()
	s.inner.Events(b)
	s.mu.Unlock()
	for _, r := range b {
		if bytes.Contains(r, readyMark) {
			s.once.Do(func() { go s.start() })
			break
		}
	}
}

func (s *launchSink) Ended(e tracer.End) { s.inner.Ended(e) }

func (s *launchSink) start() {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if s.running(ctx) {
		return
	}
	out, err := s.launch(ctx)
	switch {
	case err != nil:
		s.log("warn", fmt.Sprintf("[!] %s is not running and could not be started: %v", s.pkg, err))
	case strings.Contains(out, "No activities found"):
		s.log("warn", fmt.Sprintf("[!] %s is not running and has no launcher activity: start it on the device", s.pkg))
	default:
		s.log("info", fmt.Sprintf("[+] %s was not running: started it", s.pkg))
	}
}

// log hands the UI a log event of the same shape as the tracer's
func (s *launchSink) log(level, msg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seq--
	ev, _ := json.Marshal(map[string]any{"v": 1, "seq": s.seq, "ts": time.Now().UnixNano(),
		"type": "log", "level": level, "msg": msg})
	s.inner.Events([]json.RawMessage{ev})
}
