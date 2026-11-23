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

export type Status = 'idle' | 'authorizing' | 'starting' | 'running' | 'stopping' | 'ended'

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
  startedAt = $state(0) // ms, wall clock of session.start (or of the click)

  // non-reactive data, read after `version` changes
  syscalls: SyscallEvent[] = []
  syscallDropped = 0
  syscallCounts = new Map<string, number>()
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
