package main

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/faccimatteo/ePtracer/desktop/internal/android"
	"github.com/faccimatteo/ePtracer/desktop/internal/tracer"
	"github.com/wailsapp/wails/v2/pkg/runtime"
)

// App is what the frontend calls (window.go.main.App).
type App struct {
	ctx context.Context

	mu   sync.Mutex
	sess *tracer.Session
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
	if s == nil {
		return
	}
	s.Stop()
	select {
	case <-s.Done():
	case <-time.After(5 * time.Second):
	}
}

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
	s, err := tracer.Start(o, &sink{app: a})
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

// StartAndroidSession starts tracing an app on a device. The plan says how
// the ports were wired (the proxy's upstream to set, when intercepting).
func (a *App) StartAndroidSession(o android.Options) (android.Plan, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.sess != nil {
		return android.Plan{}, errors.New("a session is already running")
	}
	s, plan, err := android.Start(o, &sink{app: a})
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

type sink struct{ app *App }

func (k *sink) Events(batch []json.RawMessage) {
	runtime.EventsEmit(k.app.ctx, "session:events", batch)
}

func (k *sink) Ended(e tracer.End) {
	k.app.mu.Lock()
	k.app.sess = nil
	k.app.mu.Unlock()
	runtime.EventsEmit(k.app.ctx, "session:end", e)
}
