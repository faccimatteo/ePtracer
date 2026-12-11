package main

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"sync"
	"time"

	"github.com/faccimatteo/ePtracer/desktop/internal/android"
	"github.com/faccimatteo/ePtracer/desktop/internal/deskicon"
	"github.com/faccimatteo/ePtracer/desktop/internal/osproc"
	"github.com/faccimatteo/ePtracer/desktop/internal/recording"
	"github.com/faccimatteo/ePtracer/desktop/internal/tracer"
	"github.com/wailsapp/wails/v2/pkg/runtime"
)

// App is what the frontend calls (window.go.main.App).
type App struct {
	ctx context.Context

	mu   sync.Mutex
	sess *tracer.Session
	// every event of the last session, for SaveRecording
	rec *recording.Recorder
}

func NewApp() *App { return &App{} }

func (a *App) startup(ctx context.Context) { a.ctx = ctx }

// shutdown stops a running session, so that the tracer does not outlive the
// app. Closing the window closes its stdin anyway; this waits a little for
// the clean teardown (BPF programs detached).
func (a *App) shutdown(ctx context.Context) {
	a.mu.Lock()
	s := a.sess
	a.mu.Unlock()
	if s != nil {
		s.Stop()
		select {
		case <-s.Done():
		case <-time.After(5 * time.Second):
		}
	}
	a.mu.Lock()
	if a.rec != nil {
		a.rec.Discard()
	}
	a.mu.Unlock()
}

// newSink starts the recording of a new session (the previous one is
// dropped). Called with a.mu held.
func (a *App) newSink() *sink {
	if a.rec != nil {
		a.rec.Discard()
		a.rec = nil
	}
	rec, err := recording.New()
	if err != nil {
		runtime.LogWarningf(a.ctx, "no recording for this session: %v", err)
	}
	a.rec = rec
	return &sink{app: a, rec: rec}
}

// LocalTracing reports whether processes of this computer can be traced
// (Linux only); elsewhere the app offers Android devices only.
func (a *App) LocalTracing() bool { return osproc.LocalTracing() }

// Preflight checks the machine without asking for a password.
func (a *App) Preflight() tracer.Preflight {
	return tracer.RunPreflight(a.ctx)
}

// Processes lists what can be traced.
func (a *App) Processes() ([]tracer.Process, error) {
	return tracer.ListProcesses()
}

// PickProgram opens a file dialog for the program to spawn.
func (a *App) PickProgram() (string, error) {
	return runtime.OpenFileDialog(a.ctx, runtime.OpenDialogOptions{
		Title: "Program to trace",
	})
}

// StartSession starts tracing. Events arrive as "session:events" (an array
// of event objects), the end as "session:end". The returned strings are the
// command line run, to show and to copy.
func (a *App) StartSession(o tracer.Options) ([]string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.sess != nil {
		return nil, errors.New("a session is already running")
	}
	s, err := tracer.Start(o, a.newSink())
	if err != nil {
		return nil, err
	}
	a.sess = s
	return s.Command, nil
}

// AndroidDevices lists the devices adb sees.
func (a *App) AndroidDevices() ([]android.Device, error) {
	return android.Devices(a.ctx)
}

// AndroidInspect checks a device: root, ePtracer installed (pushed if
// missing or outdated), preflight.
func (a *App) AndroidInspect(serial string) android.Info {
	return android.Inspect(a.ctx, serial)
}

// AndroidPackages lists a device's apps.
func (a *App) AndroidPackages(serial string, withSystem bool) ([]android.Package, error) {
	return android.Packages(a.ctx, serial, withSystem)
}

// Icons returns the icons of processes (their Icon files) as data URIs.
func (a *App) Icons(files []string) map[string]string {
	out := make(map[string]string, len(files))
	for _, f := range files {
		if d := deskicon.Data(f); d != "" {
			out[f] = d
		}
	}
	return out
}

// AndroidIcon returns an app's launcher icon as a data URI, "" when it has
// none that can be drawn or the device does not answer.
func (a *App) AndroidIcon(serial, pkg string) string {
	uri, err := android.Icon(a.ctx, serial, pkg)
	if err != nil {
		return ""
	}
	return uri
}

// AndroidUpstream is the address to set as the proxy's upstream proxy for
// these options, before the session starts.
func (a *App) AndroidUpstream(o android.Options) string {
	return android.Upstream(o)
}

// StartAndroidSession starts tracing an app on a device. The plan says how
// the ports were wired (the proxy's upstream to set, when intercepting).
func (a *App) StartAndroidSession(o android.Options) (android.Plan, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.sess != nil {
		return android.Plan{}, errors.New("a session is already running")
	}
	s, plan, err := android.Start(o, a.newSink())
	if err != nil {
		return plan, err
	}
	a.sess = s
	return plan, nil
}

// StopSession asks the running session to stop; "session:end" follows.
func (a *App) StopSession() {
	a.mu.Lock()
	s := a.sess
	a.mu.Unlock()
	if s != nil {
		s.Stop()
	}
}

// SaveRecording asks where to save the last session's events and writes
// them there, as NDJSON. Returns the path, "" when the dialog was cancelled.
func (a *App) SaveRecording(suggested string) (string, error) {
	a.mu.Lock()
	rec, running := a.rec, a.sess != nil
	a.mu.Unlock()
	if rec == nil {
		return "", errors.New("nothing recorded")
	}
	if running {
		return "", errors.New("stop the session first")
	}
	path, err := runtime.SaveFileDialog(a.ctx, runtime.SaveDialogOptions{
		Title:           "Save the session",
		DefaultFilename: suggested,
		Filters:         []runtime.FileFilter{{DisplayName: "ePtracer recording (*.ndjson)", Pattern: "*.ndjson"}},
	})
	if err != nil || path == "" {
		return "", err
	}
	if filepath.Ext(path) == "" {
		path += ".ndjson"
	}
	return path, rec.SaveTo(path)
}

// Opened is what OpenRecording read.
type Opened struct {
	Path    string `json:"path"`
	Events  int    `json:"events"`
	Skipped int    `json:"skipped"`
}

// OpenRecording asks for a recording (or any `eptracer --json` output) and
// replays it as "session:events", then "session:end" with reason
// "recording". The frontend resets its state before calling.
func (a *App) OpenRecording() (Opened, error) {
	a.mu.Lock()
	running := a.sess != nil
	a.mu.Unlock()
	if running {
		return Opened{}, errors.New("a session is running")
	}
	path, err := runtime.OpenFileDialog(a.ctx, runtime.OpenDialogOptions{
		Title: "Open a recording",
		Filters: []runtime.FileFilter{
			{DisplayName: "ePtracer recording (*.ndjson, *.json, *.log)", Pattern: "*.ndjson;*.json;*.jsonl;*.log"},
			{DisplayName: "All files", Pattern: "*"},
		},
	})
	if err != nil || path == "" {
		return Opened{}, err
	}
	n, skipped, err := recording.Load(path, 2000, func(b []json.RawMessage) {
		runtime.EventsEmit(a.ctx, "session:events", b)
	})
	if err != nil {
		return Opened{Path: path}, err
	}
	runtime.EventsEmit(a.ctx, "session:end", tracer.End{Reason: "recording"})
	return Opened{Path: path, Events: n, Skipped: skipped}, nil
}

type sink struct {
	app *App
	rec *recording.Recorder
}

func (k *sink) Events(batch []json.RawMessage) {
	if k.rec != nil {
		k.rec.Write(batch)
	}
	runtime.EventsEmit(k.app.ctx, "session:events", batch)
}

func (k *sink) Ended(e tracer.End) {
	if k.rec != nil {
		k.rec.Finish()
	}
	k.app.mu.Lock()
	k.app.sess = nil
	k.app.mu.Unlock()
	runtime.EventsEmit(k.app.ctx, "session:end", e)
}
