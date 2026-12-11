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
  HttpMessageEvent,
  LogEvent,
  Options,
  ProcessEvent,
  SessionMeta,
  SessionStart,
  StackEvent,
  SyscallEvent,
} from './types'
import {
  addOrigin,
  aggregate,
  eventKey,
  newSummary,
  summarize,
  trafficKind,
  trafficText,
  type FuncStat,
  type OriginStat,
  type StackStat,
  type TrafficRow,
  newProxyState,
  proxyEvent,
  RetryTracker,
  type ProxyState,
} from './analysis'
import { addHttp, type HttpExchange } from './http'
export type { HttpExchange } from './http'
export type { FileStat, FuncStat, Notable, OriginStat, ProxyState, StackStat, Summary, TrafficKind, TrafficRow } from './analysis'

export const MAX_SYSCALLS = 200_000
export const MAX_STACKS = 20_000
export const MAX_LOGS = 5_000
export const MAX_HTTP = 10_000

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

class Session {
  status = $state<Status>('idle')
  version = $state(0)
  command = $state<string[]>([])
  meta = $state<SessionMeta | null>(null)
  plan = $state<AndroidPlan | null>(null)
  // the user set plan.upstream in the proxy before starting: no reminder
  upstreamSetBefore = $state(false)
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
  sampleTotal = 0 // the sampled ones (-s), the rest were taken on events
  // stacks taken on events (--stack-on): grouped, and by syscall event
  origins = new Map<string, OriginStat>()
  originTotal = 0
  stackOf = new Map<string, StackEvent>()
  // the stacks of the requests (--stack-on http), by requestStackKey
  httpStacks = new Map<string, StackEvent>()
  userFuncs = new Map<string, FuncStat>()
  kernelFuncs = new Map<string, FuncStat>()
  userStacks = new Map<string, StackStat>()
  kernelStacks = new Map<string, StackStat>()
  procs = new Map<number, ProcRow>()
  // -H: request/response pairs by request id, and in arrival order
  http = new Map<number, HttpExchange>()
  httpList: HttpExchange[] = []
  httpMessages = 0
  logs: LogEvent[] = []
  // -I: what happened to the app's connections and requests, from the log
  traffic: TrafficRow[] = []
  trafficStats = { connections: 0, requests: 0, delivered: 0, dropped: 0, retried: 0, problems: 0 }
  // -I: can the proxy be reached (from the interception log)
  proxy: ProxyState = newProxyState()
  private retries = new RetryTracker()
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
    this.sampleTotal = 0
    this.origins = new Map()
    this.originTotal = 0
    this.stackOf = new Map()
    this.httpStacks = new Map()
    this.userFuncs = new Map()
    this.kernelFuncs = new Map()
    this.userStacks = new Map()
    this.kernelStacks = new Map()
    this.procs = new Map()
    this.http = new Map()
    this.httpList = []
    this.httpMessages = 0
    this.logs = []
    this.traffic = []
    this.trafficStats = { connections: 0, requests: 0, delivered: 0, dropped: 0, retried: 0, problems: 0 }
    this.proxy = newProxyState()
    this.retries = new RetryTracker()
    this.total = 0
    this.start = null
    this.end = null
    this.error = null
    this.command = []
    this.plan = null
    this.upstreamSetBefore = false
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
        stacks: o.stacks || !!o.stackOn,
        http: o.http,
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
        stacks: o.stacks || !!o.stackOn,
        http: o.http,
        intercept: o.intercept,
      },
      'starting',
      async () => {
        // where the requests go: the same default as the tracer's bare -I
        if (o.intercept) this.proxy = newProxyState(o.proxy.trim() || '127.0.0.1:8080')
        const plan = await backend.startAndroid(o)
        this.plan = plan
        this.upstreamSetBefore = o.upstreamPort > 0 && plan.upstream === `127.0.0.1:${o.upstreamPort}`
        this.command = plan.command
      },
    )
  }

  /** a saved session, or any `eptracer --json` output */
  async openRecording() {
    this.subscribe()
    this.reset()
    this.meta = { kind: 'recording', label: '', syscalls: false, stacks: false, http: false, intercept: false }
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
        http: this.httpMessages > 0,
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
        case 'http.message':
          this.addHttp(ev as HttpMessageEvent)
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
    if (ev.trigger) {
      this.originTotal++
      addOrigin(this.origins, ev)
      if (ev.trigger.kind === 'http') {
        this.httpStacks.set(`${ev.pid}:${ev.ts}`, ev)
        if (this.httpStacks.size > MAX_HTTP) {
          const it = this.httpStacks.keys()
          for (let i = 0; i < 1000; i++) this.httpStacks.delete(it.next().value as string)
        }
      } else if (ev.trigger.kind === 'syscall') {
        this.stackOf.set(eventKey(ev.tid, ev.ts), ev)
        // the oldest go first (a Map keeps insertion order)
        if (this.stackOf.size > MAX_STACKS) {
          const it = this.stackOf.keys()
          for (let i = 0; i < 1000; i++) this.stackOf.delete(it.next().value as string)
        }
      }
      return
    }
    this.sampleTotal++
    this.stacks.push(ev)
    if (this.stacks.length > MAX_STACKS) this.stacks.splice(0, this.stacks.length - MAX_STACKS + 1000)
    aggregate(ev.user ?? [], ev.pid, this.userFuncs, this.userStacks)
    aggregate(ev.kernel ?? [], ev.pid, this.kernelFuncs, this.kernelStacks)
  }

  private addHttp(ev: HttpMessageEvent) {
    this.httpMessages++
    const known = this.http.size
    const x = addHttp(this.http, ev)
    if (this.http.size > known) this.httpList.push(x)
    if (this.httpList.length > MAX_HTTP) {
      for (const old of this.httpList.splice(0, 1000)) this.http.delete(old.id)
    }
  }

  private addTraffic(ev: LogEvent) {
    if (proxyEvent(this.proxy, ev)) {
      if (this.proxy.status === 'down') this.proxy.failSeen = Date.now()
      else if (this.proxy.recovered === ev.ts) this.proxy.recoveredSeen = Date.now()
    }
    const kind = trafficKind(ev)
    if (!kind) return
    const st = this.trafficStats
    // a request the app sent again on a new connection: its first copy was
    // not lost
    const retriedSeq = this.retries.see(ev)
    if (retriedSeq != null) {
      const row = this.traffic.find((r) => r.seq === retriedSeq)
      if (row && row.kind === 'dropped') {
        row.kind = 'retried'
        row.text += '  (sent again by the app on a new connection)'
        st.dropped--
        st.retried++
      }
    }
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

export const session = new Session()
