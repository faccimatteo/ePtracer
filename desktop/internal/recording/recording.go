// Package recording keeps every event of a session in a file, so that it can
// be saved once the session is over and opened again later. The UI keeps a
// capped window of the events; the recording has all of them.
//
// The format is the tracer's own NDJSON stream, one event per line, so a
// recording is also what `eptracer --json > file` writes.
package recording

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"os"
	"sync"
)

// Recorder writes events to a temporary file.
type Recorder struct {
	mu     sync.Mutex
	f      *os.File
	w      *bufio.Writer
	n      int
	closed bool
}

// New starts a recording in the temporary directory.
func New() (*Recorder, error) {
	f, err := os.CreateTemp("", "eptracer-session-*.ndjson")
	if err != nil {
		return nil, err
	}
	return &Recorder{f: f, w: bufio.NewWriterSize(f, 256*1024)}, nil
}

// Write appends a batch of events.
func (r *Recorder) Write(batch []json.RawMessage) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return errors.New("recording closed")
	}
	for _, ev := range batch {
		if _, err := r.w.Write(ev); err != nil {
			return err
		}
		if err := r.w.WriteByte('\n'); err != nil {
			return err
		}
		r.n++
	}
	return nil
}

// Count is the number of events written.
func (r *Recorder) Count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.n
}

// Finish flushes the recording; it can be saved from then on.
func (r *Recorder) Finish() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil
	}
	r.closed = true
	if err := r.w.Flush(); err != nil {
		r.f.Close()
		return err
	}
	return r.f.Close()
}

// SaveTo copies the finished recording to dst.
func (r *Recorder) SaveTo(dst string) error {
	if err := r.Finish(); err != nil {
		return err
	}
	in, err := os.Open(r.f.Name())
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// Discard removes the temporary file.
func (r *Recorder) Discard() {
	r.Finish()
	os.Remove(r.f.Name())
}

// Load reads a recording and hands its events to fn in batches. Lines that are
// not JSON objects are skipped, and counted.
func Load(path string, batchSize int, fn func([]json.RawMessage)) (events, skipped int, err error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, 0, err
	}
	defer f.Close()
	br := bufio.NewReaderSize(f, 256*1024)
	var batch []json.RawMessage
	for {
		line, rerr := br.ReadBytes('\n')
		if len(line) > 0 {
			line = trim(line)
			if len(line) > 0 {
				if line[0] == '{' && json.Valid(line) {
					batch = append(batch, json.RawMessage(append([]byte(nil), line...)))
					events++
				} else {
					skipped++
				}
			}
			if len(batch) >= batchSize {
				fn(batch)
				batch = nil
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return events, skipped, rerr
		}
	}
	if len(batch) > 0 {
		fn(batch)
	}
	if events == 0 {
		return 0, skipped, errors.New("no ePtracer event in this file: is it an `eptracer --json` stream?")
	}
	return events, skipped, nil
}

func trim(b []byte) []byte {
	for len(b) > 0 && (b[len(b)-1] == '\n' || b[len(b)-1] == '\r' || b[len(b)-1] == ' ') {
		b = b[:len(b)-1]
	}
	return b
}
