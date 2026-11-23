# ePtracer desktop

A GUI that runs ePtracer for you: pick a process (or a program to start), tick
what to see, press **Start tracing**. No options to learn. It shows the system
calls and the sampled stack traces live.

For now it traces processes on **this Linux computer**. Android devices over adb
come next.

## How it works

```
 GUI (Svelte, TS) ──Wails──▶ Go backend ──pkexec──▶ eptracer -P PID -S -s --json
       ▲                         │                          │
       └──── "session:events" ◀──┴──── NDJSON on stdout ◀───┘
```

- **Privileges**: ePtracer needs root. The app runs as you and starts the tracer
  through `pkexec`, which shows the system password dialog. A program started
  from the app runs as you again: the tracer drops to `PKEXEC_UID` before
  `exec`.
- **Stopping**: the tracer runs as root, so the app cannot signal it. It closes
  the tracer's stdin instead, and `--json` stops on EOF. If the app dies, the
  pipe closes as well, so a tracer is never left running.
- **Preflight**: `eptracer --check --json`, run without root, so it never asks
  for a password. BPF programs are only test-loaded by the real session.
- **Events**: the Go side batches the NDJSON lines, every 100 ms or 1000
  events, and hands them to the UI as they are. The UI keeps the last 200k
  system calls and 20k stack samples, and aggregates the stacks by function.

The stream format is described in
[`docs/design/machine-interface.md`](../docs/design/machine-interface.md).

## Layout

| path | what |
| --- | --- |
| `internal/tracer/` | locating the binary, preflight, process list, sessions. No GUI dependency: `go test ./internal/...` runs anywhere |
| `app.go`, `main.go` | the Wails glue: methods the UI calls, events it receives |
| `frontend/` | Svelte 5 + TypeScript + Vite |
| `build/linux/io.github.eptracer.policy` | polkit action for packages, installed in `/usr/share/polkit-1/actions/` |

## Developing

The tools:

```sh
sudo apt install libgtk-3-dev libwebkit2gtk-4.1-dev   # Ubuntu 24.04+ / Debian 13
go install github.com/wailsapp/wails/v2/cmd/wails@v2.10.1
```

Build ePtracer at the repository root (`make`). The app finds `../eptracer` when
it runs from `desktop/`. Otherwise set `EPTRACER=/path/to/eptracer`.

```sh
cd desktop
wails dev -tags webkit2_41       # live reload
wails build -tags webkit2_41     # build/bin/eptracer-desktop
go test ./internal/...          # backend (no frontend build needed)
npm --prefix frontend run check  # frontend types
```

To work on the UI alone in a browser, with a fake backend that streams sample
events:

```sh
npm --prefix frontend run dev    # then open http://localhost:5173/?mock
```

## Not yet

- Android devices over adb (the next step).
- Arguments with spaces for a started program: `-p` splits on spaces.
- HTTP and intercept views. The stream already carries `http.message`; the UI
  ignores it for now.
