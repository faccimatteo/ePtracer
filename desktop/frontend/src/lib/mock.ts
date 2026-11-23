// A fake backend for working on the UI in a plain browser: `npm run dev`, then
// open http://localhost:5173/?mock. Never active inside the app.
import type { AnyEvent, End, Options, Preflight, Process } from './types'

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
    { pid: 47002, ppid: 2210, comm: 'firefox', cmdline: '/usr/lib/firefox/firefox', user: 'me', uid: 1000, mine: true },
    { pid: 3120, ppid: 2210, comm: 'code', cmdline: '/usr/share/code/code --type=renderer', user: 'me', uid: 1000, mine: true },
    { pid: 812, ppid: 1, comm: 'sshd', cmdline: 'sshd: /usr/sbin/sshd -D', user: 'root', uid: 0, mine: false },
  ]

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
        Preflight: async () => pf,
        Processes: async () => procs,
        PickProgram: async () => '/usr/bin/curl',
        StopSession: async () => {
          clearInterval(timer)
          setTimeout(() => {
            emit('session:events', [ev('session.stop', { reason: 'stdin', counters: {} })])
            emit('session:end', { reason: 'stopped', stopReason: 'stdin', exitCode: 0 } satisfies End)
          }, 300)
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
              if (++n % 25 === 0) {
                b.push(ev('process.start', { pid: pid + n, ppid: pid, comm: 'api-server', via: 'fork' }))
                b.push(ev('process.exit', { pid: pid + n, comm: 'api-server', exit_code: 0 }))
              }
              emit('session:events', b)
            }, 100)
          }, 800)
          return ['pkexec', pf.binary, o.target === 'pid' ? '-P' : '-p', String(pid), '-S', '-s', '--json']
        },
      },
    },
  }
}
