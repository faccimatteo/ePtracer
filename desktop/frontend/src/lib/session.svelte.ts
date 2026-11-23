// The state of one tracing session, fed by the event batches from Go.
//
// Events go into plain (non-reactive) arrays and maps: a session can produce
// hundreds of thousands of them, and deep reactivity on each would be far too
// slow. `version` is bumped once per batch and the views derive from it.
import { backend, onEnd, onEvents } from './backend'
import type {
  AndroidOptions,
  AndroidPlan,
  AnyEvent,
  End,
  LogEvent,
  Options,
  ProcessEvent,
  SessionMeta,
  SessionStart,
  StackEvent,
  SyscallEvent,
} from './types'
import { frameName } from './format'

export const MAX_SYSCALLS = 200_000
export const MAX_STACKS = 20_000
export const MAX_LOGS = 5_000

export type Status = 'idle' | 'authorizing' | 'starting' | 'loading' | 'running' | 'stopping' | 'ended'

export interface ProcRow {
  pid: number
  ppid?: number
  comm: string
  cmdline: string
  via: string
  startTs: number
  exitTs?: number
  exit?: string
}

export interface FuncStat {
  name: string
  self: number // samples where it is the innermost frame
  total: number // samples where it appears anywhere
}

export interface StackStat {
  key: string
  frames: string[] // innermost first
  count: number
  pids: Set<number>
}

class Session {
  status = $state<Status>('idle')
  version = $state(0)
  command = $state<string[]>([])
  meta = $state<SessionMeta | null>(null)
  plan = $state<AndroidPlan | null>(null)
  start = $state<SessionStart | null>(null)
  end = $state<End | null>(null)
  error = $state<string | null>(null)
  recordingInfo = $state<{ path: string; events: number; skipped: number } | null>(null)
  startedAt = $state(0) // ms, wall clock of session.start (or of the click)

  // non-reactive data, read after `version` changes
  syscalls: SyscallEvent[] = []
  syscallDropped = 0
  syscallCounts = new Map<string, number>()
  // the Summary: over every syscall of the session, not just the window kept
  sum = newSummary()
  stacks: StackEvent[] = []
  stackTotal = 0
  userFuncs = new Map<string, FuncStat>()
  kernelFuncs = new Map<string, FuncStat>()
  userStacks = new Map<string, StackStat>()
  kernelStacks = new Map<string, StackStat>()
  procs = new Map<number, ProcRow>()
  logs: LogEvent[] = []
  // -I: what happened to the app's connections and requests, from the log
  traffic: TrafficRow[] = []
  trafficStats = { connections: 0, requests: 0, delivered: 0, dropped: 0, problems: 0 }
  total = 0

  private subscribed = false

  // on first use rather than at import: the Wails runtime (or the ?mock
  // one) must be there first
  private subscribe() {
    if (this.subscribed) return
    this.subscribed = true
    onEvents((b) => this.ingest(b))
    onEnd((e) => this.finish(e))
  }

  reset() {
    this.syscalls = []
    this.syscallDropped = 0
    this.syscallCounts = new Map()
    this.sum = newSummary()
    this.stacks = []
    this.stackTotal = 0
    this.userFuncs = new Map()
    this.kernelFuncs = new Map()
    this.userStacks = new Map()
    this.kernelStacks = new Map()
    this.procs = new Map()
    this.logs = []
    this.traffic = []
    this.trafficStats = { connections: 0, requests: 0, delivered: 0, dropped: 0, problems: 0 }
    this.total = 0
    this.start = null
    this.end = null
    this.error = null
    this.command = []
    this.plan = null
    this.recordingInfo = null
    this.version++
  }

  /** a process on this computer, through pkexec */
  async begin(o: Options) {
    await this.run(
      {
        kind: 'local',
        label: o.target === 'pid' ? `PID ${o.pid}` : [o.program, ...o.args].join(' '),
        syscalls: o.syscalls,
        stacks: o.stacks,
        intercept: false,
      },
      'authorizing',
      async () => {
        this.command = await backend.start(o)
      },
    )
  }

  /** an app on an Android device, through adb and su */
  async beginAndroid(o: AndroidOptions, deviceLabel: string) {
    await this.run(
      {
        kind: 'android',
        label: `${o.package} · ${deviceLabel}`,
        syscalls: o.syscalls,
        stacks: o.stacks,
        intercept: o.intercept,
      },
      'starting',
      async () => {
        const plan = await backend.startAndroid(o)
        this.plan = plan
        this.command = plan.command
      },
    )
  }

  /** a saved session, or any `eptracer --json` output */
  async openRecording() {
    this.subscribe()
    this.reset()
    this.meta = { kind: 'recording', label: '', syscalls: false, stacks: false, intercept: false }
    this.status = 'loading'
    try {
      const o = await backend.openRecording()
      if (!o.path) {
        this.status = 'idle'
        return
      }
      this.meta = { ...this.meta, label: o.path.split('/').pop() ?? o.path }
      this.recordingInfo = o
    } catch (e) {
      this.status = 'idle'
      this.error = String(e)
    }
  }

  /** a name for the saved file: what was traced, and when */
  suggestedName(): string {
    const what = (this.meta?.label ?? 'session').split(' ')[0].replace(/[^A-Za-z0-9._-]+/g, '_').slice(0, 60)
    const d = new Date(this.startedAt || Date.now())
    const pad = (n: number) => String(n).padStart(2, '0')
    return `eptracer-${what}-${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}-${pad(d.getHours())}${pad(d.getMinutes())}.ndjson`
  }

  private async run(meta: SessionMeta, first: Status, start: () => Promise<void>) {
    this.subscribe()
    this.reset()
    this.meta = meta
    this.status = first
    this.startedAt = Date.now()
    try {
      await start()
    } catch (e) {
      this.status = 'idle'
      this.error = String(e)
    }
  }

  stop() {
    if (this.status === 'running' || this.status === 'authorizing' || this.status === 'starting') {
      this.status = 'stopping'
      backend.stop()
    }
  }

  /** back to the setup screen, keeping nothing */
  close() {
    this.reset()
    this.status = 'idle'
  }

  private finish(e: End) {
    // a recording says what it holds by its content
    if (this.meta?.kind === 'recording') {
      this.meta = {
        ...this.meta,
        syscalls: this.syscalls.length > 0,
        stacks: this.stackTotal > 0,
        intercept: this.traffic.length > 0,
      }
    }
    this.end = e
    this.status = 'ended'
    this.version++
  }

  private ingest(batch: AnyEvent[]) {
    for (const ev of batch) {
      this.total++
      switch (ev.type) {
        case 'session.start':
          this.start = ev as SessionStart
          this.startedAt = ev.ts / 1e6
          break
        case 'session.ready':
          if (this.status === 'authorizing' || this.status === 'starting') this.status = 'running'
          break
        case 'syscall':
          this.addSyscall(ev as SyscallEvent)
          break
        case 'stack':
          this.addStack(ev as StackEvent)
          break
        case 'process.start':
        case 'process.exec':
        case 'process.exit':
          this.addProc(ev as ProcessEvent)
          break
        case 'log':
          this.logs.push(ev as LogEvent)
          if (this.logs.length > MAX_LOGS) this.logs.splice(0, this.logs.length - MAX_LOGS)
          this.addTraffic(ev as LogEvent)
          break
      }
    }
    // a session.start without session.ready yet still means the password
    // was accepted
    if ((this.status === 'authorizing' || this.status === 'starting') && this.start) this.status = 'running'
    this.version++
  }

  private addSyscall(ev: SyscallEvent) {
    this.syscallCounts.set(ev.name, (this.syscallCounts.get(ev.name) ?? 0) + 1)
    summarize(this.sum, ev)
    this.syscalls.push(ev)
    if (this.syscalls.length > MAX_SYSCALLS) {
      const cut = this.syscalls.length - MAX_SYSCALLS + 10_000 // trim in chunks
      this.syscalls.splice(0, cut)
      this.syscallDropped += cut
    }
  }

  private addStack(ev: StackEvent) {
    this.stackTotal++
    this.stacks.push(ev)
    if (this.stacks.length > MAX_STACKS) this.stacks.splice(0, this.stacks.length - MAX_STACKS + 1000)
    aggregate(ev.user ?? [], ev.pid, this.userFuncs, this.userStacks)
    aggregate(ev.kernel ?? [], ev.pid, this.kernelFuncs, this.kernelStacks)
  }

  private addTraffic(ev: LogEvent) {
    const kind = trafficKind(ev)
    if (!kind) return
    const st = this.trafficStats
    if (kind === 'connection') st.connections++
    else if (kind === 'request') st.requests++
    else if (kind === 'delivered') st.delivered++
    else if (kind === 'dropped') st.dropped++
    else if (kind === 'problem') st.problems++
    this.traffic.push({ ts: ev.ts, seq: ev.seq, kind, text: trafficText(ev.msg) })
    if (this.traffic.length > MAX_LOGS) this.traffic.splice(0, this.traffic.length - MAX_LOGS)
  }

  private addProc(ev: ProcessEvent) {
    const cmd = ev.cmdline?.join(' ')
    let row = this.procs.get(ev.pid)
    if (ev.type === 'process.start' || !row) {
      row = {
        pid: ev.pid,
        ppid: ev.ppid,
        comm: ev.comm,
        cmdline: cmd ?? row?.cmdline ?? '',
        via: ev.via ?? '',
        startTs: ev.ts,
      }
      this.procs.set(ev.pid, row)
    }
    if (ev.type === 'process.exec') {
      row.comm = ev.comm
      if (cmd) row.cmdline = cmd
    }
    if (ev.type === 'process.exit') {
      row.exitTs = ev.ts
      row.exit = ev.signal ? `signal ${ev.signal}` : `exit ${ev.exit_code ?? 0}`
    }
  }
}

export interface FileStat {
  path: string
  opens: number
  writes: number // opened for writing, created or truncated
  pids: Set<number>
  first: number
  relative: boolean // relative to a directory fd, not the cwd
}

export interface Notable {
  ts: number
  pid: number
  name: string
  what: string
}

export interface Summary {
  files: Map<string, FileStat>
  programs: Notable[]
  privileges: Notable[]
  execMemory: Notable[]
  // syscalls per second, keyed by the second since the epoch
  perSecond: Map<number, number>
}

const MAX_NOTABLE = 5000

function newSummary(): Summary {
  return { files: new Map(), programs: [], privileges: [], execMemory: [], perSecond: new Map() }
}

const PRIVILEGED = new Set(['setuid', 'setgid', 'capset', 'prctl', 'ptrace', 'mount', 'umount', 'keyctl', 'chown'])

function push(list: Notable[], n: Notable) {
  if (list.length < MAX_NOTABLE) list.push(n)
}

function summarize(sum: Summary, ev: SyscallEvent) {
  const sec = Math.floor(ev.ts / 1e9)
  sum.perSecond.set(sec, (sum.perSecond.get(sec) ?? 0) + 1)
  const a = ev.args ?? {}
  switch (ev.name) {
    case 'openat': {
      const path = typeof a.filename === 'string' ? a.filename : null
      if (!path) break
      let f = sum.files.get(path)
      if (!f) {
        f = { path, opens: 0, writes: 0, pids: new Set(), first: ev.ts, relative: a.dfd !== -100 && !path.startsWith('/') }
        sum.files.set(path, f)
      }
      f.opens++
      const flags = typeof a.flags === 'number' ? a.flags : 0
      if ((flags & 3) !== 0 || flags & 0o100 || flags & 0o1000) f.writes++
      f.pids.add(ev.pid)
      break
    }
    case 'execve':
      push(sum.programs, { ts: ev.ts, pid: ev.pid, name: 'execve', what: String(a.filename ?? '?') })
      break
    case 'mprotect':
    case 'mmap': {
      const prot = typeof a.prot === 'number' ? a.prot : 0
      if (!(prot & 4)) break // PROT_EXEC
      const anon = ev.name === 'mmap' && a.fd === -1
      const len = ev.name === 'mmap' ? a.length : a.len
      push(sum.execMemory, {
        ts: ev.ts,
        pid: ev.pid,
        name: ev.name,
        what: `${a.addr} · ${len} bytes · ${prot & 2 ? 'writable and executable' : 'executable'}${anon ? ' · anonymous' : ''}`,
      })
      break
    }
    default:
      if (PRIVILEGED.has(ev.name)) {
        push(sum.privileges, {
          ts: ev.ts,
          pid: ev.pid,
          name: ev.name,
          what: Object.entries(a)
            .map(([k, v]) => `${k}=${v}`)
            .join(', '),
        })
      }
  }
}

export type TrafficKind = 'connection' | 'request' | 'delivered' | 'dropped' | 'problem' | 'info'

export interface TrafficRow {
  ts: number
  seq: number
  kind: TrafficKind
  text: string
}

/** The interception lines of the log, by what they say happened */
function trafficKind(ev: LogEvent): TrafficKind | null {
  const m = ev.msg
  if (m.startsWith('[>] intercept')) return 'connection'
  const bridge = m.startsWith('[bridge]')
  const splice = /Splice of|Interception of|cannot reach the proxy|did not answer the CONNECT|refused the tunnel/i.test(m)
  if (!bridge && !splice) return null
  if (ev.level === 'error' || /cannot be reached|did not answer|refused the tunnel|no captured key/.test(m)) return 'problem'
  if (/queued for the proxy/.test(m)) return 'request'
  if (/ delivered/.test(m)) return 'delivered'
  if (/dropped|abandoned|refused|not delivered/.test(m)) return 'dropped'
  return 'info'
}

function trafficText(m: string): string {
  return m.replace(/^\[bridge\]\s*/, '').replace(/^\[>\]\s*intercept\s*/, '').replace(/\s{2,}/g, '  ')
}

function aggregate(
  frames: StackEvent['user'],
  pid: number,
  funcs: Map<string, FuncStat>,
  stacks: Map<string, StackStat>,
) {
  if (!frames.length) return
  const names = frames.map(frameName)
  const seen = new Set<string>()
  names.forEach((n, i) => {
    let f = funcs.get(n)
    if (!f) funcs.set(n, (f = { name: n, self: 0, total: 0 }))
    if (i === 0) f.self++
    if (!seen.has(n)) {
      f.total++
      seen.add(n)
    }
  })
  const key = names.join('\n')
  let s = stacks.get(key)
  if (!s) stacks.set(key, (s = { key, frames: names, count: 0, pids: new Set() }))
  s.count++
  s.pids.add(pid)
}

export const session = new Session()
