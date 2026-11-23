package recording

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	r, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Discard()
	r.Write([]json.RawMessage{json.RawMessage(`{"seq":1,"type":"session.start"}`), json.RawMessage(`{"seq":2,"type":"syscall"}`)})
	r.Write([]json.RawMessage{json.RawMessage(`{"seq":3,"type":"session.stop"}`)})
	dst := filepath.Join(t.TempDir(), "s.ndjson")
	if err := r.SaveTo(dst); err != nil {
		t.Fatal(err)
	}
	if r.Count() != 3 {
		t.Fatalf("count %d", r.Count())
	}
	var got []string
	n, skipped, err := Load(dst, 2, func(b []json.RawMessage) {
		for _, e := range b {
			got = append(got, string(e))
		}
	})
	if err != nil || n != 3 || skipped != 0 || len(got) != 3 || !strings.Contains(got[2], "session.stop") {
		t.Fatalf("load: %d %d %v %q", n, skipped, err, got)
	}
	// saving twice works: the recording stays once finished
	if err := r.SaveTo(dst + "2"); err != nil {
		t.Fatal(err)
	}
}

func TestLoadSkipsNoise(t *testing.T) {
	p := filepath.Join(t.TempDir(), "mixed.ndjson")
	os.WriteFile(p, []byte("10:00 INFO text log\n{\"seq\":1}\r\n\n{broken\n{\"seq\":2}"), 0o644)
	n, skipped, err := Load(p, 100, func([]json.RawMessage) {})
	if err != nil || n != 2 || skipped != 2 {
		t.Fatalf("%d %d %v", n, skipped, err)
	}
	os.WriteFile(p, []byte("just text\n"), 0o644)
	if _, _, err := Load(p, 100, func([]json.RawMessage) {}); err == nil {
		t.Fatal("a text file was accepted")
	}
}
