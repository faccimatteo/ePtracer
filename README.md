# ePtracer

eBPF process analyzer for **Linux and Android**: see what a process does and what it
exchanges over the network, **TLS included**, and put an intercepting proxy (Burp Suite,
ZAP, mitmproxy, Caido) in its path. You do not configure the app, install a CA or patch an APK.

One static binary per architecture, root only, nothing to install on the target.

## Contents

- [What it can do](#what-it-can-do)
- [Supported platforms](#supported-platforms)
- [Install](#install)
- [Usage](#usage)
  - [Syscalls and stack traces](#syscalls-and-stack-traces)
  - [Reading HTTP/HTTPS traffic (`-H`)](#reading-httphttps-traffic--h)
  - [Intercepting through a proxy (`-I`)](#intercepting-through-a-proxy--i)
  - [Proxy with its own certificate (`--tls-mode mitm`)](#proxy-with-its-own-certificate---tls-mode-mitm)
  - [Android apps](#android-apps)
  - [All options](#all-options)
- [How it works](#how-it-works)
- [Known limits](#known-limits)
- [Build](#build)
- [Testing](#testing)

## What it can do

| Feature | Flag | In short |
| --- | --- | --- |
| Syscall tracing | `-S` | Every syscall of the process, with decoded arguments |
| Stack sampling | `-s` | User and kernel frames, symbolized |
| Stacks on events | `--stack-on`, `--stack-at` | Which code made a syscall (`openat`, `mprotect`, `ptrace`…), sent an HTTP request, raised a fault signal, or ran a given offset of a stripped library |
| HTTP/HTTPS decoding | `-H` | Read inside the process, so certificate pinning does not apply. HTTP/1.x and HTTP/2 messages come out whole, byte for byte |
| Real interception | `-I` | The proxy can stall, edit and drop requests. The app keeps its real TLS session (pinning holds) and ePtracer decrypts it with the app's own keys: no CA, no proxy settings, no iptables. HTTP/1.1, HTTP/2 and WebSocket; each request reaches the server at most once |
| Android apps by package | `-a` | The whole app, started now or later, including TLS libraries loaded at run time or shipped inside the APK |
| Process trees | `-F` | Follows forked children, like `strace -f` |

TLS stacks covered: **OpenSSL / BoringSSL** (including Android Conscrypt and Cronet), **NSS**,
**GnuTLS**, **wolfSSL**, **mbedTLS** and **Go `crypto/tls`**.

## Supported platforms

| Architecture | Binary | Runs on |
| --- | --- | --- |
| **x86_64** | `eptracer-<version>-linux-x86_64` | Linux, Android emulator |
| **aarch64** (arm64) | `eptracer-<version>-linux-aarch64` | Linux, Android devices |

The binary is the same for every distribution and Android release: it is statically linked
against musl, and CO-RE/BTF makes the BPF side portable. Support depends on the **kernel** only:

| Requirement | Why |
| --- | --- |
| Linux **≥ 5.10** | Ring buffers, `cgroup/getpeername4`, `tp_btf` |
| BTF (`/sys/kernel/btf/vmlinux`) | CO-RE relocations |
| uprobes, cgroup v2 at `/sys/fs/cgroup` | TLS capture, interception (`-I`) |
| root | Loading BPF programs |

| Platform | Supported | Not supported |
| --- | --- | --- |
| **Linux** | Ubuntu 20.04 (HWE) / 22.04 / 24.04+, Debian 11+, RHEL / Rocky / Alma 9+, Fedora, Arch, Alpine, openSUSE, Amazon Linux 2 and 2023 | Ubuntu 20.04 on its 5.4 GA kernel, Debian 10, RHEL 8 |
| **Android** | **Android 13+**, and Android 12 devices with a GKI 5.10 kernel that ships BTF | Android 11, devices upgraded on 4.19/5.4 kernels, Android 12/12L emulators (no BTF) |

```sh
sudo eptracer --check   # checks this kernel and test-loads every BPF program
```

Details are in [docs/internals.md](docs/internals.md#kernel-requirements-in-detail).

## Install

Download the binary for your architecture from the
[releases](https://github.com/faccimatteo/ePtracer/releases). Each release has checksums in
`SHA256SUMS` and attested build provenance.

```sh
# Linux
sudo ./eptracer-linux-x86_64 --check

# Android (rooted device)
adb push eptracer-linux-aarch64 /data/local/tmp/eptracer
adb shell su -c '/data/local/tmp/eptracer --check'
```

Optional: `certutil` (`libnss3-tools`), only for `-I` against NSS apps (Firefox, Thunderbird, Chromium).

## Usage

Pick the target with **`-p "cmd"`** (spawn), **`-P PID`** (attach), **`-a PACKAGE`** (Android
app) or **`--uid UID`**, then add what you want to see: **`-S`** syscalls, **`-s`** stack traces,
**`-H`** HTTP printed in the terminal, **`-I`** HTTP through a proxy. They combine freely.

`eptracer -h` lists the common options, `eptracer --help-all` every one.

### Syscalls and stack traces

```sh
sudo ./eptracer -P 4242 -S            # syscalls
sudo ./eptracer -P 4242 -s            # stack samples
sudo ./eptracer -p ./run.sh -S -F     # a script and every process it starts
```

Sampling shows where the time goes. To know **which code did something**, take the stack at the
event itself:

```sh
# the stack of every file open, memory made executable, ptrace, and fault signal
sudo ./eptracer -P 4242 -S --stack-on openat,mprotect,ptrace,signals
# which code sent each HTTP request
sudo ./eptracer -P 4242 -H --stack-on http
# the stack each time this code runs: a frame -s printed as "<no-symbol> libguard.so+0x1a2f0"
sudo ./eptracer -a com.example.app --stack-at /data/app/.../lib/arm64/libguard.so+0x1a2f0
```

With `-S` and `--json`, a stack taken on a system call carries the `tid` and timestamp of its
`syscall` event. `signals` covers SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGTRAP, SIGABRT and SIGSYS
raised by the target, a crash or a debugger check (ART uses SIGSEGV for its implicit null
checks: those show up too). `--stack-freq` sets the sampling rate of `-s` (999 per second and
CPU by default).

### Reading HTTP/HTTPS traffic (`-H`)

This mode is read-only. It works through pinning and needs no proxy.

```sh
sudo ./eptracer -p "curl -s https://example.com" -H   # spawn and decode
sudo ./eptracer -P 4242 -H -t -o                      # TLS only, HTTP only
sudo ./eptracer -P 4242 -H -D ./captured              # plus one raw file per message
sudo ./eptracer -P 4242 -H --ssl-lib /path/libcustomssl.so
```

```
═══════════════════════════════════════════════════════════════════════════
 #1  REQUEST   POST https://api.example.com/v1/login
      14:22:07.481920  TLS  93.184.216.34:443  pid=8123 tid=8140 comm=curl  184 bytes
───────────────────────────────────────────────────────────────────────────
POST /v1/login HTTP/1.1
Host: api.example.com
Content-Type: application/json
Content-Length: 37

{"user":"admin","password":"hunter2"}
```

| Option | Effect |
| --- | --- |
| *(default)* | Bodies unchunked and inflated (gzip/deflate), the headers that describe them restated |
| `--raw` | Messages byte for byte (CRLF, chunks, compressed bodies), ready to replay |
| `-D DIR` | One raw file per message (`0001-request.http`, …) |
| `--http-chunks` | Live chunk view, also for non-HTTP traffic (WebSocket, other protocols) |

### Intercepting through a proxy (`-I`)

The proxy really is in the path: **Intercept stalls the app, an edit changes what the server
receives, a drop closes the app's connection.** The app completes its handshake with the
**real server**, so pinning, Certificate Transparency and mTLS all hold: ePtracer decrypts with
the session keys read inside the process, hands each request to the proxy, and re-encrypts
what the proxy releases.

```sh
sudo ./eptracer -p "curl https://example.com" -I              # proxy at 127.0.0.1:8080
sudo ./eptracer -P 4242 -I 9090                               # proxy at 127.0.0.1:9090
sudo ./eptracer -P 4242 -I 10.0.0.5:8080 --intercept-ports 443
sudo ./eptracer -P 4242 -I direct                             # no proxy: check the redirect works
```

Set ePtracer as the proxy's **upstream proxy** at `127.0.0.1:8082` (`--bridge-port` to move it):

- Burp: Settings → Network → Connections → Upstream proxy servers, destination `*`.
- Caido: Upstream Proxies.

Behaviour:

- **At most once.** A request of the app reaches the server once: a proxy retry or a late forward
  is refused.
- **Proxy history.** Only the real host and port (`https://api.example.com/...`), on kept-alive
  connections.
- **Repeater / Intruder.** They work: what is not an app request goes to the same server on a
  connection of ePtracer's own (no mTLS client certificate there), kept alive for the next send.
- **Streams.** gRPC streams, SSE and long downloads are passed on as they come. If the proxy holds
  them until they end, as most do, the app gets them from the server after 2 s and the proxy only
  records them (visible, not editable). Bidirectional gRPC streams go to the server directly.
- **Other protocols over TLS.** Relayed as they are, without the proxy.
- **QUIC.** UDP/443 is blocked so the app falls back to HTTP/2. `--no-block-quic` lets it through.
- **Existing connections.** With `-P`, `-a` or `--uid`, connections the app opened before
  ePtracer started are closed (`SOCK_DESTROY`, like `ss -K`), each only once idle, never with a
  request in flight: no request reaches the server twice. The app reconnects and the new
  connection goes through the proxy. A busy connection is watched until its first idle moment.
  `--keep-connections` leaves them all alone.
- **`--splice-strict`.** Closes connections the proxy cannot see (no key, TLS 1.2, non-HTTP).
  Without it, they pass through uninspected.

#### Servers only a proxy can reach (`--server-proxy`)

By default ePtracer connects to the real server itself, at the address the app resolved. A
test environment behind a VPN or an IP allow-list, or a host that only resolves on another
network, is then unreachable, and the app hangs on its connect. `--server-proxy HOST:PORT` opens
that connection as a `CONNECT` **by host name** through an HTTP proxy that has the route, and
that proxy also resolves the name:

```sh
# the proxy that reaches the servers runs in a VM on the workstation
socat TCP-LISTEN:8090,bind=127.0.0.1,fork TCP:172.16.195.148:8080   # on the host
adb reverse tcp:8090 tcp:8090
./eptracer -a com.example.app -I 192.168.0.20:8082 --server-proxy 127.0.0.1:8090
```

That proxy must pass the TLS through **untouched**: if it presents its own certificate, the app
sees that one instead of the server's and pinning refuses it. In Burp: Settings → Network → TLS
→ TLS pass through, for the hosts concerned (or `.*`). The proxy that shows the traffic (`-I`) and
the one that reaches the servers (`--server-proxy`) can be two different proxies.

### Proxy with its own certificate (`--tls-mode mitm`)

The classic setup: TLS is tunnelled to the proxy, which presents its own certificate. Pinned
apps refuse it; it is there for proxies that cannot take an upstream proxy.

```sh
sudo ./eptracer -p "curl https://example.com" -I --tls-mode mitm -H   # CA auto-trusted
sudo ./eptracer -P 4242 -I --tls-mode mitm --proxy-ca ./proxy-ca.pem  # proxy other than Burp/mitmproxy
```

- **CA trust.** For `-p`, ePtracer fetches the CA from the proxy and exports it to the child's
  trust-store variables. For NSS apps it imports the CA into the app's own `cert9.db`. Nothing
  is installed machine-wide.
- **Attached process (`-P`).** The app must already trust the proxy CA.
- **User.** The spawned process runs as the user behind `sudo`, not as root, so GUI and Electron
  apps start normally.

### Android apps

The `aarch64` binary runs directly on a rooted device. Apps are selected by package, so no PID
is needed:

```sh
# read-only, pinning-proof
./eptracer -a com.example.app -H

# through Burp on the workstation
adb reverse tcp:8080 tcp:8080      # on the host: device 127.0.0.1:8080 → proxy
adb forward tcp:8082 tcp:8082      # on the host: proxy upstream → device bridge
./eptracer -a com.example.app -I
```

Conscrypt (OkHttp, Retrofit, `HttpURLConnection`), Cronet and Flutter are all covered.
Splice (the `-I` default) is what makes this work on Android: system apps cannot be handed a
CA and most apps pin.
Tested against Google Maps (Cronet, HTTP/2, pinned) and Etsy.

### All options

`eptracer -h`:

```
Target (one of)
    -p, --program=<str>       program to spawn and trace
    -P, --pid=<str>           PID to attach to
    -a, --package=<str>       Android app: every process of the package, started now or later
    --uid=<int>               every process running as this uid
    -F, --follow-forks        trace the child processes of the target too

What to trace (any combination)
    -S, --show-syscall        system calls
    -s, --show-stacktrace     stack traces
    --stack-on=<str>          stack of the target at each of these system calls (comma separated
                              names, e.g. openat,mprotect,ptrace) and, with 'signals', at each
                              fault signal it raises (SIGSEGV, SIGTRAP, SIGABRT...); with 'http'
                              and -H, at each request it sends
    --stack-at=<str>          stack of the target at each call of FILE+OFFSET (comma separated),
                              the form -s prints frames without a symbol in
    -H, --show-http           HTTP traffic, TLS included, printed here with bodies decoded
    -I, --intercept=<str>     HTTP traffic through a proxy (Burp, Caido) at HOST:PORT or PORT,
                              bare -I: 127.0.0.1:8080. TLS spliced: pinning holds, no CA to trust

Output
    -f, --log-file=<str>      log to FILE instead of stdout
    -v, --verbose             verbose debug output
    --check                   check whether this kernel can run ePtracer, then exit
    --json                    machine-readable output: one JSON event per line on stdout (NDJSON),
                              logs on stderr; a closed stdin stops the tracer
```

`eptracer --help-all` adds:

```
Advanced
    -L, --ssl-lib=<str>       comma separated TLS libraries to hook (default: autodetect)
    -t, --tls-only            -H: capture TLS traffic only, ignore cleartext sockets
    -o, --http-only           -H: drop captured payloads that do not look like HTTP
    --raw                     -H: print the messages exactly as exchanged
    -d, --http-decode         -H: unchunk and decompress bodies (the default; kept for compatibility)
    -D, --http-dump-dir=<str> -H: write each raw message to its own file in DIR
    --http-chunks             -H: show the captured chunks live instead of reassembling messages
    --tls-mode=<str>          -I: 'splice' (default) or 'mitm'
    --proxy-ca=<str>          -I mitm: proxy CA to trust for the spawned process (PEM or DER)
    --server-proxy=<str>      -I splice: reach the real servers through this HTTP proxy (CONNECT by host name)
    --bridge-port=<int>       -I: port the proxy uses as its upstream proxy (default: 8082)
    --intercept-port=<int>    -I: loopback port the redirected connections land on (default: a free one)
    --intercept-ports=<str>   -I: comma separated destination ports to intercept (default: all)
    --keep-connections        -I: leave alone the connections opened before ePtracer started
    --no-block-quic           -I splice: let the target's UDP/443 (QUIC) through, uncaptured
    --splice-strict           -I splice: close what the proxy could not see (no key, TLS 1.2, not HTTP)
    --splice-hold-ms=<int>    -I splice: how long a client record waits for its key (default: 200)
    --stack-freq=<int>        -s: samples per second on each CPU (default: 999)
```

## How it works

ePtracer has a kernel side (eBPF, `src/eptracer.bpf.c`) and a userspace side (`src/eptracer.c`,
`src/tracers/`), which talk through BPF maps and ring buffers. The full write-up is in
[docs/internals.md](docs/internals.md). The splice design is in
[docs/design/tls-splice-proxy.md](docs/design/tls-splice-proxy.md).

**Syscall tracing.** A `raw_syscalls/sys_enter` tracepoint filters events for the target and
pushes them to a ring buffer, which `tracers/syscall.c` decodes:

![Syscall analysis architecture](docs/eptracer_syscall_analysis.png)

**Stack traces.** A `perf_event` program samples the target with `bpf_get_stack()` (the same
call takes the stack on `raw_syscalls/sys_enter`, `signal/signal_generate` and uprobes for
`--stack-on`/`--stack-at`), and
`tracers/stacktrace.c` symbolizes the frames with blazesym (Android MiniDebugInfo and kernel
frames included; frames without a symbol show their file and offset, see
[internals](docs/internals.md)):

![Backtrace analysis architecture](docs/eptracer_backtrace_analysis.png)

**HTTP decoding.** Uprobes on the TLS library read the plaintext *before* encryption and *after*
decryption, while socket tracepoints cover cleartext HTTP:

```
                 target process
  ┌────────────────────────────────────────────┐
  │  app code                                  │
  │      │ SSL_write(ssl, "GET / HTTP/1.1…")   │
  │      ▼                                     │
  │  libssl.so  ── uprobe ────────────────►  plaintext, before encryption
  │      │                                     │
  │      │ write(fd, "\x17\x03\x03…")          │
  └──────┼─────────────────────────────────────┘
         ▼
      kernel  ── tracepoint ─────────────────►  cleartext HTTP only
```

**Interception.** A `cgroup/connect4` program sends each connection to a loopback slot that
encodes its real destination. The SNI or `Host` header gives the authority for the proxy's
`CONNECT`:

```
   traced app                    kernel                 ePtracer            Burp
  ────────────      ──────────────────────────    ────────────────    ────────────
   connect(1.2.3.4:443)
        │
        └──▶ cgroup/connect4 ── rewrite ──▶ 127.0.0.7:<port> ──▶ accept()
                    │                                              │
                    └─ orig_dst_map[5] = 1.2.3.4:443               │  SNI: api.example.com
                                                                   └──▶ CONNECT api.example.com:443
                                                                        (Intercept / edit / drop)
```

On Android 15+, netd owns the connect hook exclusively, so the redirect happens at the
`connect(2)` syscall entry instead.

## Known limits

- **TLS stacks.** No `rustls`, no pure-Java JSSE (desktop), and no statically linked, stripped
  BoringSSL (Flutter, some Cronet builds) for `-H`. `-I` covers them all, because it does not
  depend on the library.
- **Go.** Stripped binaries and Go older than 1.17 are not hooked.
- **Body decoding (`-H`).** Inflates `gzip` and `deflate` only; `br` and `zstd` are left as they are.
- **Attaching mid-connection.** Connections already open fall back to the chunk view.
- **`-I` and IPv6.** Sockets pinned with `IPV6_V6ONLY` cannot be redirected. UDP (QUIC, DNS)
  is not intercepted in mitm mode.
- **Listener port.** The `-I` listener accepts loopback only, but the port is
  open: do not expose it to untrusted networks.

The full list per feature is in [docs/internals.md](docs/internals.md).

## Build

```sh
git clone --recursive https://github.com/faccimatteo/ePtracer.git && cd ePtracer
./scripts/build-static.sh   # static binary in Docker (Alpine): dist/eptracer-$(uname -m)
```

This produces the release binary for the host architecture. For `aarch64` on an x86_64 host,
use QEMU binfmt with `DOCKER_PLATFORM=linux/arm64`.

For development, a dynamic build on the host:

```sh
./build.sh                                        # installs toolchains, fetches submodules, runs make
git submodule update --init --recursive && make   # if the dependencies are already there
```

Submodules: **bpftool** (with **libbpf**), **blazesym**, **argparse**, **log.c**.

## Testing

| Suite | Covers | Runs on |
| --- | --- | --- |
| unit (`bench/run_unit.sh`) | TLS records, key store, anchor search, HTTP/1 framing | every build |
| kernel (`tests/e2e/run.sh`) | Every feature on 5.10, 5.15, 6.1, 6.6, 6.12, 6.18, 7.2, RHEL 9 and bpf-next; 5.4 must be refused | [little-vm-helper](https://github.com/cilium/little-vm-helper) VMs |
| distro (`tests/distro/run.sh IMAGE`) | TLS libraries of 10 distributions, x86_64 and arm64 | privileged containers |
| android (`tests/android/run.sh`) | Conscrypt, `-a`/`--package`, splice, Android 15+ redirect on API 33–36; API 30–32 must be refused | x86_64 emulator |

```sh
sudo tests/e2e/run.sh                     # this machine
tests/distro/run.sh fedora:latest         # a distribution, in Docker
tests/android/run.sh -s emulator-5554     # emulator or rooted device
```

CI (`.github/workflows/ci.yml`) runs every suite and writes a compatibility table to the run
summary. A `v*` tag publishes the binaries.
