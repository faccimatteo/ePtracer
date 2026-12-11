package android

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/faccimatteo/ePtracer/desktop/internal/tracer"
)

type memSink struct {
	mu   sync.Mutex
	msgs []string
}

func (m *memSink) Events(b []json.RawMessage) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, r := range b {
		var ev struct{ Type, Msg string }
		json.Unmarshal(r, &ev)
		m.msgs = append(m.msgs, ev.Type+" "+ev.Msg)
	}
}
func (m *memSink) Ended(tracer.End) {}

func TestLaunchSink(t *testing.T) {
	ready := []json.RawMessage{json.RawMessage(`{"v":1,"seq":3,"type":"session.ready"}`)}
	for _, c := range []struct {
		running bool
		out     string
		want    string // the log line, "" for none
		calls   int
	}{
		{false, "Events injected: 1", "started it", 1},
		{false, "** No activities found to run, monkey aborted.", "no launcher activity", 1},
		{true, "", "", 0},
	} {
		in := &memSink{}
		s := newLaunchSink(in, "S", "com.x.y")
		calls := 0
		done := make(chan struct{}, 4)
		s.running = func(context.Context) bool { defer func() { done <- struct{}{} }(); return c.running }
		s.launch = func(context.Context) (string, error) { calls++; return c.out, nil }
		s.Events(ready)
		s.Events(ready) // once only
		<-done
		time.Sleep(50 * time.Millisecond)
		in.mu.Lock()
		got := strings.Join(in.msgs, "|")
		in.mu.Unlock()
		if calls != c.calls || (c.want != "" && !strings.Contains(got, c.want)) || (c.want == "" && strings.Contains(got, "log ")) {
			t.Errorf("running=%v: %d launches, events %q", c.running, calls, got)
		}
	}
}
