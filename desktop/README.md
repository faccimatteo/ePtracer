# ePtracer desktop

A GUI that runs ePtracer for you: pick a process (or a program to start), tick
what to see, press **Start tracing**. No options to learn. It shows the system
calls and the sampled stack traces live.

Two targets:

- **This computer** (Linux): a running process or a program to start.
- **Android device** (rooted, over adb): an app by package. Its HTTP(S)
  traffic can go through your proxy (Burp, Caido) with TLS spliced, so
  certificate pinning keeps working and no CA has to be installed.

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

### Android

- **Device**: `adb devices`, then root (`su -c id`), the ABI and ePtracer's
  preflight run on the device. The static build for the ABI
  (`dist/eptracer-aarch64` or `-x86_64`) is pushed to
  `/data/local/tmp/eptracer-desktop` when missing or different (sha256).
- **Session**: `adb shell su -c '… -a PACKAGE … --json'`. Stopping closes stdin,
  which reaches the tracer through adb; a `kill -INT` follows 3 s later as a
  fallback, only if the pid still is an ePtracer.
- **Ports**: when intercepting, the device's bridge (8082) is forwarded to this
  computer (`adb forward`, 127.0.0.1:8082 when free) and the app shows what to
  set as the proxy's upstream. A proxy, or server proxy, on this computer's
  loopback is mapped to the device with `adb reverse`. Mappings the app made
  are removed when the session ends.
- **Server proxy**: `--server-proxy`, for test environments only a proxy can
  reach (see the main README).
- **Live tests** drive the app themselves (`monkey`, a swipe): an idle app
  makes no system call. `EPTRACER_TEST_SERIAL` and `EPTRACER_TEST_PACKAGE`
  turn them on; `EPTRACER_TEST_PROXY` (a proxy the device reaches, with the
  bridge as its upstream) adds an end-to-end interception test.
- **Interception** is off until ticked: with no proxy listening, the app's
  traffic would go nowhere.
- **Traffic tab**: the interception's own account of each connection and
  request (queued, delivered, dropped, problems), from its log. The requests
  themselves are in the proxy.

The stream format is described in
[`docs/design/machine-interface.md`](../docs/design/machine-interface.md).

## Layout

| path | what |
| --- | --- |
| `internal/tracer/` | locating the binary, preflight, process list, sessions. No GUI dependency: `go test ./internal/...` runs anywhere |
| `internal/android/` | adb: devices, apps, installing the binary, sessions and port mappings |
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
EPTRACER_TEST_SERIAL=<serial> EPTRACER_TEST_PACKAGE=<running app> \
  go test -run Live ./internal/android   # against a rooted device
npm --prefix frontend run check  # frontend types
npm --prefix frontend test       # frontend analysis (Vitest)
```

To work on the UI alone in a browser, with a fake backend that streams sample
events:

```sh
npm --prefix frontend run dev    # then open http://localhost:5173/?mock
```

`?mock&rec=/real.ndjson` makes "Open recording" load a real recording placed in
`frontend/` (`*.ndjson` there is git-ignored): the views on real stacks and
system calls, without a device.

## Not yet

- 32-bit Android (armeabi-v7a): there is no static build for it.
- Arguments with spaces for a started program: `-p` splits on spaces.
- Structured intercept events (`intercept.*` in the stream design): the
  Traffic tab reads the log lines meanwhile. `http.message` (`-H`) is not
  shown yet.
