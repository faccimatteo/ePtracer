# Phase 1: a machine interface for ePtracer (`--json`)

Status: steps 1–3 implemented (`session.*`, `log`, `syscall`, `stack`, `process.*`,
`http.*`, plus `check` for `--check`). Step 4 (intercept events) is postponed: the app
starts with local syscall and stack tracing (see `desktop/`). Branch: `desktop-app`.

## Why

The desktop app (phase 2) needs to drive ePtracer and show what it sees: syscalls, stack
traces, HTTP messages and what happened to each request on its way through the proxy.
Today all of that is human text on stdout: `eptracer{pid=...}` lines, a framed stack
dump, HTTP banners, and `[bridge]` log lines. Parsing that text would tie the GUI to
wording that changes with every fix.

Phase 1 gives the existing C binary a **stable, structured event stream**. It changes
nothing in the tracers or the BPF side, and it is useful without the GUI too: scripts, CI
and other tools can consume it.

## Non-goals

- No rewrite and no new tracing feature. The same events, in a parseable form.
- No GUI, no daemon, no network listener. The app reaches the binary through
  `adb exec-out` / `ssh` and reads its stdout.
- No change to the text output, which stays the default.

## Interface

```
eptracer -a com.example.app -S -s -I --json
```

- **`--json`**: stdout carries **NDJSON**, one event per line and nothing else. Human logs
  go to stderr (or `-f FILE`), and they are also emitted as `log` events.
- **stdin EOF stops the tracer**, like SIGINT, but only in `--json` mode and only when stdin
  is a pipe or a socket (a terminal or `/dev/null` is not a control channel). When the app
  closes the adb or ssh session, the tracer cleans up (BPF programs, cgroup attachments,
  listeners) instead of staying behind, which today means a manual `kill -INT`.
- **`--json-body-max N`** (default 1 MiB): an HTTP body is cut at N bytes and the event
  carries `"truncated": true`. `-D DIR` still writes full raw messages.

### Envelope

Every event has:

| field  | type   | meaning |
| ---    | ---    | --- |
| `v`    | int    | schema version, `1`. Changes within a version only add fields |
| `seq`  | int    | per-run counter, strictly increasing in stdout order |
| `ts`   | int    | wall clock, ns since the Unix epoch, of when the event *happened* (kernel timestamp + boot offset, as the HTTP path already does), not when it was printed |
| `type` | string | one of the types below |

### Event types

**`session.start`**: once, first line.
`version`, `arch`, `kernel`, `target` (`{"program"|"pid"|"package"|"uid": ...}`, plus the
resolved `uid`), `modes` (`["syscall","stack","http","intercept"]`), `intercept`
(`{"proxy":"127.0.0.1:8080","tls_mode":"splice","bridge_port":8082}`), `tracer_pid`.

**`session.ready`**: tracing is live. The resolved `pid` or `uid`, and with `-I` the
`listen_port` of the redirect and the splice `bridge_port`.

**`session.stop`**: once, last line. `reason`: `signal` (SIGINT, SIGTERM, SIGHUP), `stdin`,
`stdout_closed` (the reader went away: the event is then never read, the reason is for the
logs), `nothing_to_trace`, `check`, `error` (with `error`, the last error logged).
`counters`: events by type.

**`syscall`**: `pid`, `name`, `args` as an object with typed values (`fd` int, `filename`
string, `addr` as a `"0x..."` string, `flags` int), plus `raw`, the six raw arguments. It
covers the same set of syscalls `-S` traces today; on x86_64 that includes `open`, which musl
and static binaries still call instead of `openat`.

**`stack`**: `pid`, `tid`, `cpu`, `kernel` and `user`, both lists of frames
`{"addr":"0x...","sym":"name","off":"0x..","module":"/path","file":"...","line":N,"inlined":[...]}`.
A frame without a symbol has `module` and `module_off` (its file and the offset in it) when it
is in a file, only `addr` otherwise. A stack taken on an event rather than sampled has a
`trigger`: `{"kind":"syscall","syscall":"openat","nr":56}` (`--stack-on`; same `tid` and `ts`
as the `syscall` event, when `-S` emits one for that call),
`{"kind":"signal","signal":"SIGSEGV","sig":11,"code":1,"to":PID}` (`--stack-on signals`),
`{"kind":"http","proto":"http/1.1"|"h2","conn":N}` (`--stack-on http` with `-H`: the code that
sent a request, taken at the write that starts it; its `ts` is the request's `stack_ts`) or
`{"kind":"probe","at":"/path/lib.so+0x1234"}` (`--stack-at`). `session.start` then has
`"stack":{"freq":N,"on":"...","at":"..."}`.

**`http.message`**: one per reassembled HTTP/1.x or HTTP/2 message, from `-H`.

| field | meaning |
| --- | --- |
| `id` | message number, the `#N` of the text output |
| `conn` | connection id: stable for every message of one connection |
| `kind` | `request` / `response` |
| `reply_to` | for a response, the `id` of its request (a link by id, not by text) |
| `stack_ts` | for a request, with `--stack-on http`: the `ts` of the `stack` event taken when it was sent (same `pid`) |
| `proto` | `http/1.1`, `http/2` |
| `source` | `tls` / `cleartext` |
| `pid`, `tid`, `comm` | who sent or received it |
| `peer` | `{"ip":"...","port":N}`, the destination the app asked for |
| `method`, `url` / `status`, `reason` | start line, split |
| `headers` | `[[name, value], ...]`, order and duplicates kept |
| `body` | base64, decoded as `-H` decodes it (`--raw`: as exchanged) |
| `body_len`, `truncated`, `complete`, `decoded` | flags |

**`http.data`**: chunks of traffic that is not HTTP (WebSocket, other protocols), the
same thing `--http-chunks` shows: `conn`, `direction`, `data` (base64).

**`intercept.flow`**: one per connection redirected by `-I`. `flow` (the bridge number,
e.g. `5`), `host`, `port`, `proto` (`http/1.1`/`http/2`/`opaque`), `pid`, `comm`,
`state` (`open`, `closed`, `error`), `error`.

**`intercept.request`**: what happened to an app request on its way through the proxy,
the structured form of today's `[bridge]` lines. `id` (`"5.3"`), `flow`, `method`, `url`,
`state`:

- `queued`: handed to the proxy;
- `delivered`: the proxy's response reached the app, with `bytes`;
- `refused`: with `code` (`409` duplicate, `410` abandoned) and `reason`;
- `revived`: an abandoned copy reused for a re-request;
- `direct`: a request from Repeater/Intruder sent on ePtracer's own connection;
- `not_delivered`: with `reason`.

**`process.start`** / **`process.exec`** / **`process.exit`** (`--json` only): the life of
the traced processes. `pid`, `comm`; `ppid` and `via` (`fork`, `exec`, `uid`, `existing`)
on start; `cmdline` (array) on start and exec; `exit_code` or `signal` on exit.
A `uid` start (an Android app process leaving zygote) is written about 300 ms after the
switch, with the switch's `ts`, so that `comm` and `cmdline` are the app's and not
zygote's: it can follow the process's first syscalls in the stream. Its exit, if sooner,
writes it first. Where the kernel has no `syscalls/sys_exit_setuid` tracepoints (Android
GKI), the switch is taken from `raw_syscalls/sys_exit`.

**`check`** / **`check.summary`** (`--check --json`): one `check` per preflight line,
`name`, `status` (`ok`/`warn`/`fail`), `detail`; then `supported`, `failures`, `warnings`,
and `complete` (false without root: BPF programs were not test-loaded).

**`log`**: every `log_*` line, with `level`, `msg`, `file`, `line`. Nothing that reaches
the text output is lost in JSON mode.

### Example

```json
{"v":1,"seq":1,"ts":1795113671187011000,"type":"session.start","version":"0.9.0","arch":"aarch64","kernel":"5.10.198-android13","target":{"package":"com.example.bank.test","uid":10379},"modes":["syscall","intercept"],"intercept":{"proxy":"127.0.0.1:8080","tls_mode":"splice","bridge_port":8082},"tracer_pid":15778}
{"v":1,"seq":2,"ts":1795113671194934000,"type":"syscall","pid":15978,"name":"openat","args":{"dfd":-100,"filename":"/system/bin","flags":2621440,"mode":0},"raw":["0xffffff9c","0x7b46231810","0x280000","0x0","0x0","0x0"]}
{"v":1,"seq":3,"ts":1795113765412000000,"type":"intercept.request","id":"5.3","flow":5,"method":"POST","url":"https://api.example.com/services/rest/login/prelogin/session/start","state":"queued"}
{"v":1,"seq":4,"ts":1795113766020000000,"type":"intercept.request","id":"5.3","flow":5,"state":"delivered","bytes":777}
```

## Implementation

All in C, inside the current binary, with no new dependency (the build stays static musl).

1. **`src/tracers/json_out.c`**, about 300 lines: a minimal writer. It handles string
   escaping (a byte that is not valid UTF-8 becomes U+FFFD), base64, ints, hex addresses and
   arrays. It writes each line in one `write(2)` under a mutex, because the syscall,
   stack, HTTP and bridge threads all emit events. It also owns `seq` and the clock
   offset.
2. **Output switch**: a global `output_json`. Every place that prints today checks it:
   - `syscall_event_handler` (`tracers/syscall.c`): the `switch` already knows every
     argument's type, so each case fills a field list instead of an `snprintf`;
   - `stack_event_handler` / `print_frame` (`tracers/stacktrace.c`): collect the frames,
     then emit one event;
   - `print_message_banner` and the body writers (`tracers/http_message.c`,
     `tracers/http2_message.c`): the stream metadata is already there;
     `conn_state->request_line` turns into a request id;
   - `bridge_log` (`tracers/splice_bridge.c`, 47 call sites): the state changes listed
     above become `bridge_event(...)` calls; everything else stays a `log` event.
3. **Logs**: a `log.c` callback (`log_add_callback`) turns each log line into a `log`
   event. In JSON mode the console handler moves to stderr.
4. **stdout hygiene**: the stream writes to a private copy of fd 1, and fd 1 itself is
   pointed at stderr. Whatever still prints text (tracers not converted yet, libbpf, a
   spawned target, which inherits fd 1) lands on stderr and can never corrupt the stream.
5. **stdin EOF**: a thread reading stdin sets `stop_requested` on EOF, the same path
   SIGINT takes.
6. **Timestamps**: syscall and stack events carry a kernel timestamp (`bpf_ktime_get_boot_ns`)
   converted with the existing HTTP clock offset, rather than `clock_gettime` at
   receive time as the syscall path does now. This is the only BPF-side change: one field
   added to two event structs.

## Tests

- **Unit** (`bench/run_unit.sh`): the writer's escaping, base64 and invalid UTF-8 handling.
- **Linux e2e** (`tests/e2e/run.sh`): the existing scenarios run once more with `--json`.
  Every line must parse, `seq` must increase, and the expected events must be there
  (`syscall` openat of `/proc/self/status`, `http.message` for `/ep-clear`, a request and
  response pair linked by `reply_to`, `intercept.request` going from `queued` to `delivered`
  in the splice scenario).
- **Android emulator** (`tests/android/run.sh`): the package and splice scenarios with
  `--json`, the same checks. This also adds `-S`/`-s` to Android CI, which today does not
  cover them.
- **Schema**: `docs/design/events.schema.json`, checked by the e2e with a small Python
  validator (stdlib only).

## Steps and estimate

| # | Step | Estimate |
| --- | --- | --- |
| 1 | `json_out.c`, `--json`, `session.*`, `log` events, stdout hygiene, stdin EOF | 2–3 days |
| 2 | `syscall` and `stack` events, kernel timestamps | 2 days |
| 3 | `http.message` / `http.data` (HTTP/1 and HTTP/2, `reply_to`, body cap) | 3–4 days |
| 4 | `intercept.flow` / `intercept.request` from the bridge | 2–3 days |
| 5 | Schema, unit tests, e2e on Linux and Android, docs | 2–3 days |

About **2–3 weeks** in all. Each step is usable on its own and can be merged separately.

## Open questions

- HTTP bodies: decoded only (the default), or decoded and raw both, at double the size?
  Proposal: decoded, and raw only with `--raw`, as in the text output.
- Should events cover the target's lifecycle (`process.start` / `process.exit`) for the
  GUI's process list? The BPF side already has `sched_process_fork`, `sched_process_exec` and
  `sched_process_exit` programs (they keep the PID filter up to date); their events would
  only have to reach userspace. Proposal: yes, in step 2.
- A control channel beyond stdin EOF (pausing a mode, changing the proxy at run time)?
  Proposal: not in phase 1. Restarting the binary is cheap, and the app can do it.
