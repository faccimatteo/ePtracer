// A fake backend for working on the UI in a plain browser: `npm run dev`, then
// open http://localhost:5173/?mock. Never active inside the app.
import type { AndroidInfo, AndroidOptions, AnyEvent, End, Options, Preflight, Process } from './types'

type Cb = (...data: unknown[]) => void

export function installMock() {
  const subs = new Map<string, Cb[]>()
  const emit = (name: string, data: unknown) => subs.get(name)?.forEach((cb) => cb(data))
  let timer: ReturnType<typeof setInterval> | undefined
  let seq = 0
  const ev = (type: string, extra: Record<string, unknown>): AnyEvent =>
    ({ v: 1, seq: ++seq, ts: Date.now() * 1e6, type, ...extra }) as AnyEvent

  const userStacks = [
    ['__memmove_avx_unaligned_erms', 'parse_chunk', 'read_body', 'handle_request', 'worker_loop', 'start_thread'],
    ['sha256_block_data_order', 'SHA256_Update', 'hmac_update', 'verify_token', 'handle_request', 'worker_loop', 'start_thread'],
    ['__libc_read', 'read_body', 'handle_request', 'worker_loop', 'start_thread'],
    ['json_parse_value', 'json_parse', 'handle_request', 'worker_loop', 'start_thread'],
  ]
  // -H: a request and, most of the time, its response
  let hid = 0
  // UTF-8 first: btoa takes Latin-1 only, and the bodies have ellipses and the like
  const enc = (t: string) => btoa(String.fromCharCode(...new TextEncoder().encode(t)))
  const calls: [string, string, string, number, string, string][] = [
    ['POST', 'api.example.com', '/v1/auth/token', 200, '{"grant_type":"password","username":"demo"}', '{"access_token":"eyJhbGciOi…","expires_in":3600}'],
    ['GET', 'api.example.com', '/v1/accounts?limit=20', 200, '', '{"items":[{"id":"acc_1","balance":1204.5},{"id":"acc_2","balance":88}],"next":null}'],
    ['GET', 'cdn.example.com', '/img/logo@2x.png', 304, '', ''],
    ['POST', 'telemetry.example.net', '/collect', 204, '{"event":"screen_view","screen":"home"}', ''],
    ['GET', 'api.example.com', '/v1/config/flags', 404, '', '{"error":"not_found"}'],
    ['PUT', 'api.example.com', '/v1/profile', 500, '{"name":"Demo"}', 'upstream timed out'],
  ]
  function httpPair(pid: number, comm: string): AnyEvent[] {
    const [method, host, path, status, reqBody, resBody] = calls[hid % calls.length]
    const id = ++hid * 2
    const peer = { ip: '93.184.216.' + (hid % 200), port: 443 }
    const req = ev('http.message', {
      id, conn: hid, kind: 'request', proto: 'http/1.1', source: 'tls', pid, tid: pid, comm, peer, method,
      url: 'https://' + host + path,
      headers: [['Host', host], ['User-Agent', 'okhttp/4.12.0'], ['Accept', 'application/json'], ...(reqBody ? [['Content-Type', 'application/json'], ['Content-Length', String(reqBody.length)]] : []), ['Authorization', 'Bearer demo-token']],
      body: reqBody ? enc(reqBody) : undefined, body_len: reqBody.length, complete: true,
    })
    // the stack of the code that sent it (--stack-on http)
    const stack = ev('stack', {
      pid, tid: pid, cpu: 0, trigger: { kind: 'http', proto: 'http/1.1', conn: hid }, kernel: [],
      user: [
        { addr: '0x7f01', sym: 'SSL_write', module: '/usr/lib/libssl.so.3' },
        { addr: '0x7f02', sym: 'Curl_ossl_send', module: '/usr/lib/libcurl.so.4' },
        { addr: '0x5501', sym: ['fetch_accounts', 'login', 'upload_events', 'refresh_config'][hid % 4], module: '/opt/app/client' },
        { addr: '0x5502', sym: 'main', module: '/opt/app/client' },
      ],
    })
    ;(req as { stack_ts?: number }).stack_ts = stack.ts
    if (hid % 9 === 0) return [stack, req] // no answer (yet)
    const res = ev('http.message', {
      id: id + 1, conn: hid, kind: 'response', reply_to: id, proto: 'http/1.1', source: 'tls', pid, tid: pid, comm, peer, status,
      reason: { 200: 'OK', 204: 'No Content', 304: 'Not Modified', 404: 'Not Found', 500: 'Internal Server Error' }[status],
      headers: [['Content-Type', resBody.startsWith('{') ? 'application/json' : 'text/plain'], ['Content-Length', String(resBody.length)], ['Server', 'nginx'], ['Cache-Control', 'no-store']],
      body: resBody ? enc(resBody) : undefined, body_len: resBody.length, complete: true, decoded: hid % 2 === 0,
    })
    res.ts = req.ts + (20 + (hid % 7) * 35) * 1e6
    return [stack, req, res]
  }
  const files = ['/etc/ld.so.cache', '/lib/x86_64-linux-gnu/libc.so.6', '/proc/self/status', '/etc/hosts', '/tmp/cache.db']

  const pf: Preflight = {
    binary: '/home/user/ePtracer/eptracer',
    items: [
      { name: 'kernel', status: 'ok', detail: '6.8.0 x86_64' },
      { name: 'platform', status: 'ok', detail: 'Linux' },
      { name: 'privileges', status: 'fail', detail: 'euid 1000: run as root' },
      { name: 'BTF', status: 'ok', detail: '/sys/kernel/btf/vmlinux (6966 KiB)' },
      { name: 'uprobes', status: 'ok', detail: 'uprobe PMU available' },
      { name: 'cgroup v2', status: 'ok', detail: 'mounted at /sys/fs/cgroup' },
    ],
    supported: true,
    complete: false,
    elevation: { mode: 'pkexec' },
  }
  const procs: Process[] = [
    { pid: 48211, ppid: 1, comm: 'api-server', cmdline: '/opt/api/api-server --port 8080', user: 'me', uid: 1000, mine: true },
    { pid: 47002, ppid: 2210, comm: 'firefox', cmdline: '/usr/lib/firefox/firefox', user: 'me', uid: 1000, mine: true, icon: '/mock/browser.svg' },
    { pid: 3120, ppid: 2210, comm: 'code', cmdline: '/usr/share/code/code --type=renderer', user: 'me', uid: 1000, mine: true, icon: '/mock/editor.svg' },
    { pid: 812, ppid: 1, comm: 'sshd', cmdline: 'sshd: /usr/sbin/sshd -D', user: 'root', uid: 0, mine: false },
  ]

  // icons drawn here, as the backend hands them out: data URIs
  const tile = (bg: string, fg: string, glyph: string) =>
    'data:image/svg+xml;base64,' +
    enc(
      `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 96 96"><rect width="96" height="96" rx="22" fill="${bg}"/>` +
        `<text x="48" y="64" font-family="sans-serif" font-size="46" font-weight="700" text-anchor="middle" fill="${fg}">${glyph}</text></svg>`,
    )
  const mockIcons: Record<string, string> = {
    '/mock/browser.svg': tile('#ff7139', '#fff', 'B'),
    '/mock/editor.svg': tile('#1f6feb', '#fff', '{}'),
    'com.example.bank.test': tile('#0b6e4f', '#fff', '€'),
    'com.example.shop': tile('#ffd60a', '#111', 'S'),
  }

  window.runtime = {
    EventsOn(name: string, cb: Cb) {
      subs.set(name, [...(subs.get(name) ?? []), cb])
      return () => subs.set(name, (subs.get(name) ?? []).filter((c) => c !== cb))
    },
    ClipboardSetText: async () => true,
  }
  window.go = {
    main: {
      App: {
        // ?mock&nolocal: the app as on macOS or Windows
        LocalTracing: async () => !new URLSearchParams(location.search).has('nolocal'),
        Preflight: async () => pf,
        Processes: async () => procs,
        Icons: async (files: string[]) => Object.fromEntries(files.filter((f) => mockIcons[f]).map((f) => [f, mockIcons[f]])),
        AndroidIcon: async (_serial: string, pkg: string) => {
          await new Promise((r) => setTimeout(r, 300))
          return mockIcons[pkg] ?? ''
        },
        PickProgram: async () => '/usr/bin/curl',
        StopSession: async () => {
          clearInterval(timer)
          setTimeout(() => {
            emit('session:events', [ev('session.stop', { reason: 'stdin', counters: {} })])
            emit('session:end', { reason: 'stopped', stopReason: 'stdin', exitCode: 0 } satisfies End)
          }, 300)
        },
        AndroidDevices: async () => [
          { serial: '0A1B2C3D4E5F', state: 'device', model: 'Pixel 7a', emulator: false },
          { serial: 'emulator-5554', state: 'device', model: 'sdk gphone64 x86 64', emulator: true },
          { serial: 'R58M1234', state: 'unauthorized', model: '', emulator: false },
        ],
        AndroidInspect: async (serial: string): Promise<AndroidInfo> => {
          await new Promise((r) => setTimeout(r, 400))
          return {
            serial, model: 'Pixel 7a', android: '14', abi: 'arm64-v8a', kernel: '5.10.198-android13-4',
            root: true, binary: '/repo/dist/eptracer-aarch64', pushed: true, supported: true,
            items: [
              { name: 'kernel', status: 'ok', detail: '5.10.198-android13-4 aarch64' },
              { name: 'platform', status: 'ok', detail: 'Android 14 (API 34)' },
              { name: 'privileges', status: 'ok', detail: 'running as root' },
              { name: 'BTF', status: 'ok', detail: '/sys/kernel/btf/vmlinux' },
            ],
          }
        },
        AndroidPackages: async () => [
          { name: 'com.example.bank.test', uid: 10366, running: true, system: false },
          { name: 'com.example.shop', uid: 10291, running: false, system: false },
          { name: 'org.example.notes', uid: 10283, running: false, system: false },
        ],
        AndroidUpstream: async (o: AndroidOptions) => (/:8082$/.test(o.proxy.trim()) ? '127.0.0.1:8083' : '127.0.0.1:8082'),
        StartAndroidSession: async (o: AndroidOptions) => {
          seq = 0
          setTimeout(() => {
            emit('session:events', [
              ev('session.start', { version: 'dev', modes: ['intercept'] }),
              ev('session.ready', { uid: 10366 }),
              ev('log', { level: 'info', msg: '[+] Tracing every process of ' + o.package + ' (uid 10366)' }),
            ])
            let n = 0
            const hosts = ['api.example.com', 'cdn.example.com', 'auth.example.com']
            timer = setInterval(() => {
              n++
              const h = hosts[n % hosts.length]
              const b: AnyEvent[] = []
              if (n % 4 === 1) b.push(ev('log', { level: 'info', msg: `[>] intercept ${h}:443  TLS  pid=25939 comm=OkHttp  via splice` }))
              b.push(ev('log', { level: 'info', msg: `[bridge] ${n}.0 POST ${h}/v1/session/${n} queued for the proxy` }))
              // ?mock&proxydown: a proxy that is not listening yet, for the first 20 s
              if (location.search.includes('proxydown') && n < 50) {
                b.push(ev('log', { level: 'info', msg: `[bridge] ${n}: proxy ${o.proxy || '127.0.0.1:8080'} unreachable (connect: Connection refused), connection closed` }))
                b.push(ev('log', { level: 'info', msg: `[bridge] ${n}.0 abandoned by the app` }))
                emit('session:events', b)
                return
              }
              if (n % 7 === 0) b.push(ev('log', { level: 'info', msg: `[bridge] ${n}.0 dropped: the proxy answered the app itself` }))
              else b.push(ev('log', { level: 'info', msg: `[bridge] ${n}.0 ${h}/v1/session/${n} delivered (${500 + n} bytes)` }))
              if (n % 11 === 0) b.push(ev('log', { level: 'error', msg: `[!] Splice of tracker.example.net:443: the server cannot be reached` }))
              if (o.http && n % 2 === 0) b.push(...httpPair(25939, 'OkHttp Dispatch'))
              emit('session:events', b)
            }, 400)
          }, 600)
          return {
            upstream: o.upstreamPort ? '127.0.0.1:' + o.upstreamPort : '127.0.0.1:8082',
            reversed: [8090],
            command: ['adb', '-s', o.serial, 'shell', 'su', '-c', '/data/local/tmp/eptracer-desktop -a ' + o.package + ' -I ' + o.proxy + ' --json'],
          }
        },
        SaveRecording: async (name: string) => '/home/user/' + name,
        OpenRecording: async () => {
          // ?mock&rec=FILE: a real recording, served by the dev server
          const rec = new URLSearchParams(location.search).get('rec')
          if (rec) {
            const lines = (await (await fetch(rec)).text()).split('\n').filter((l) => l.startsWith('{'))
            const evs = lines.map((l) => JSON.parse(l) as AnyEvent)
            for (let i = 0; i < evs.length; i += 2000) emit('session:events', evs.slice(i, i + 2000))
            emit('session:end', { reason: 'recording', exitCode: 0 } satisfies End)
            return { path: rec, events: evs.length, skipped: 0 }
          }
          seq = 0
          const pid = 4242
          const b: AnyEvent[] = [ev('session.start', { version: 'dev', modes: ['syscall', 'stack'] })]
          for (let i = 0; i < 3000; i++) {
            const k = i % 10
            if (k < 6) b.push(ev('syscall', { pid, tid: pid, name: k < 3 ? 'read' : 'openat', args: k < 3 ? { fd: 3, buf: '0x1', count: 4096 } : { dfd: -100, filename: files[i % files.length], flags: i % 7 === 0 ? 577 : 524288, mode: 0 } }))
            else {
              const st = userStacks[i % userStacks.length]
              b.push(ev('stack', { pid, tid: pid, cpu: 0, user: st.map((sym) => ({ addr: '0x1', sym })), kernel: [] }))
            }
          }
          b.push(ev('session.stop', { reason: 'stdin' }))
          emit('session:events', b)
          emit('session:end', { reason: 'recording', exitCode: 0 } satisfies End)
          return { path: '/home/user/eptracer-api-server-20261123-1200.ndjson', events: b.length, skipped: 0 }
        },
        StartSession: async (o: Options) => {
          seq = 0
          const pid = o.pid || 51234
          setTimeout(() => {
            emit('session:events', [
              ev('session.start', { version: 'dev', modes: ['syscall', 'stack'] }),
              ev('process.start', { pid, comm: 'api-server', via: 'existing', cmdline: ['/opt/api/api-server', '--port', '8080'] }),
              ev('session.ready', { pid }),
              ev('log', { level: 'info', msg: '[+] Tracing PID ' + pid }),
            ])
            let n = 0
            timer = setInterval(() => {
              const b: AnyEvent[] = []
              for (let i = 0; i < 40; i++) {
                const k = Math.random()
                const tid = pid + (i % 3)
                if (k < 0.4) b.push(ev('syscall', { pid, tid, name: 'read', args: { fd: 3 + (i % 4), buf: '0x7ffd5c2a1000', count: 4096 } }))
                else if (k < 0.6) b.push(ev('syscall', { pid, tid, name: 'openat', args: { dfd: -100, filename: files[i % files.length], flags: 524288, mode: 0 } }))
                else if (k < 0.75) b.push(ev('syscall', { pid, tid, name: 'mmap', args: { addr: '0x0', length: 8192, prot: 3, flags: 34, fd: -1, off: 0 } }))
                else if (k < 0.85) b.push(ev('syscall', { pid, tid, name: 'mprotect', args: { addr: '0x7f12a0000000', len: 4096, prot: 1 } }))
                else {
                  const s = userStacks[Math.floor(Math.random() * userStacks.length)]
                  b.push(
                    ev('stack', {
                      pid, tid, cpu: i % 8,
                      user: s.map((sym, j) => ({ addr: '0x55d0' + (1000 + j).toString(16), sym })),
                      kernel: Math.random() < 0.3 ? [{ addr: '0xffffffff81a0', sym: 'copy_user_generic' }, { addr: '0xffffffff81b0', sym: 'vfs_read' }, { addr: '0xffffffff81c0', sym: 'ksys_read' }] : [],
                    }),
                  )
                }
              }
              if (n % 9 === 0) b.push(ev('syscall', { pid, tid: pid, name: 'mmap', args: { addr: '0x0', length: 65536, prot: 7, flags: 34, fd: -1, off: 0 } }))
              if (n % 13 === 0) b.push(ev('syscall', { pid: pid + n, tid: pid + n, name: 'execve', args: { filename: '/system/bin/sh', argv: '0x1', envp: '0x2' } }))
              if (n === 20) b.push(ev('syscall', { pid, tid: pid, name: 'setuid', args: { uid: 0 } }))
              if (n % 5 === 0) {
                const o = ev('syscall', { pid, tid: pid, name: 'openat', args: { dfd: -100, filename: n % 10 ? '/data/data/app/shared_prefs/session.xml' : '/system/xbin/su', flags: 577, mode: 432 } })
                b.push(o)
                // --stack-on openat: the same tid and ts as its syscall
                b.push({
                    ...ev('stack', {
                      pid, tid: pid, cpu: 1, trigger: { kind: 'syscall', syscall: 'openat', nr: 56 }, kernel: [],
                      user: [
                        { addr: '0x7f10a1', sym: '__openat' },
                        n % 10
                          ? { addr: '0x55d0a2', sym: 'prefs::Store::save(std::string const&)', file: 'src/prefs/store.cc', line: 88 }
                          : { addr: '0x7c11f0', module: '/data/app/com.x/lib/arm64/libguard.so', module_off: '0x1a2f0' },
                        n % 10
                          ? { addr: '0x55d0a3', sym: 'session::persist()' }
                          : { addr: '0x7c1004', module: '/data/app/com.x/lib/arm64/libguard.so', module_off: '0x18004' },
                        { addr: '0x55d0a4', sym: 'main' },
                      ],
                    }),
                    ts: o.ts,
                  } as AnyEvent)
              }
              if (n % 17 === 3)
                b.push(ev('stack', {
                  pid, tid: pid + 1, cpu: 2, trigger: { kind: 'signal', signal: 'SIGSEGV', sig: 11, code: 1, to: pid + 1 },
                  kernel: [{ addr: '0xffffffc0', sym: 'do_page_fault' }],
                  user: [{ addr: '0x7c2200', module: '/data/app/com.x/lib/arm64/libguard.so', module_off: '0x2200' }, { addr: '0x55d0b0', sym: 'worker::run()' }],
                }))
              if (o.http && n % 4 === 0) b.push(...httpPair(pid, 'api-server'))
              if (++n % 25 === 0) {
                b.push(ev('process.start', { pid: pid + n, ppid: pid, comm: 'api-server', via: 'fork' }))
                b.push(ev('process.exit', { pid: pid + n, comm: 'api-server', exit_code: 0 }))
              }
              emit('session:events', b)
            }, 100)
          }, 800)
          return ['pkexec', pf.binary, o.target === 'pid' ? '-P' : '-p', String(pid), '-S', '-s', ...(o.stackOn ? ['--stack-on', o.stackOn] : []), '--json']
        },
      },
    },
  }
}
