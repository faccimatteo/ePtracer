// The analysis behind the views, as plain functions over events: no Svelte,
// so it is tested on its own (analysis.test.ts).
import { stackNames, triggerLabel } from './format'
import type { Frame, LogEvent, StackEvent, SyscallEvent } from './types'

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

export function newSummary(): Summary {
  return { files: new Map(), programs: [], privileges: [], execMemory: [], perSecond: new Map() }
}

const PRIVILEGED = new Set(['setuid', 'setgid', 'capset', 'prctl', 'ptrace', 'mount', 'umount', 'keyctl', 'chown'])

function push(list: Notable[], n: Notable) {
  if (list.length < MAX_NOTABLE) list.push(n)
}

export function summarize(sum: Summary, ev: SyscallEvent) {
  const sec = Math.floor(ev.ts / 1e9)
  sum.perSecond.set(sec, (sum.perSecond.get(sec) ?? 0) + 1)
  const a = ev.args ?? {}
  switch (ev.name) {
    case 'open':
    case 'openat': {
      const path = typeof a.filename === 'string' ? a.filename : null
      if (!path) break
      let f = sum.files.get(path)
      if (!f) {
        f = { path, opens: 0, writes: 0, pids: new Set(), first: ev.ts, relative: ev.name === 'openat' && a.dfd !== -100 && !path.startsWith('/') }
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

export type TrafficKind = 'connection' | 'request' | 'delivered' | 'dropped' | 'retried' | 'problem' | 'info'

export interface TrafficRow {
  ts: number
  seq: number
  kind: TrafficKind
  text: string
}

/** The interception lines of the log, by what they say happened */
export function trafficKind(ev: LogEvent): TrafficKind | null {
  const m = ev.msg
  if (m.startsWith('[>] intercept')) return 'connection'
  const bridge = m.startsWith('[bridge]')
  const splice = /Splice of|Interception of|cannot reach the proxy|did not answer the CONNECT|refused the tunnel/i.test(m)
  if (!bridge && !splice) return null
  // "no captured key" is not one: the keys usually follow ("came late")
  if (ev.level === 'error' || /cannot be reached|did not answer|refused the tunnel|proxy \S+ unreachable/.test(m)) return 'problem'
  if (/queued for the proxy/.test(m)) return 'request'
  // the proxy forwarding a request already settled: the same request again,
  // not one more lost
  if (/refused: (the app abandoned it|already delivered)/.test(m)) return 'info'
  if (/ delivered/.test(m)) return 'delivered'
  if (/dropped|abandoned|refused|not delivered/.test(m)) return 'dropped'
  return 'info'
}

export function trafficText(m: string): string {
  return m.replace(/^\[bridge\]\s*/, '').replace(/^\[>\]\s*intercept\s*/, '').replace(/\s{2,}/g, '  ')
}

export function aggregate(
  frames: Frame[],
  pid: number,
  funcs: Map<string, FuncStat>,
  stacks: Map<string, StackStat>,
) {
  const names = stackNames(frames)
  if (!names.length) return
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


/** The stacks taken on one kind of event, from one code path */
export interface OriginStat {
  key: string
  label: string // triggerLabel
  names: string[] // user frames, innermost first (stackNames)
  count: number
  pids: Set<number>
  first: number
  last: number
  sample: StackEvent // the latest one, for its frames
}

/**
 * Event-triggered stacks (--stack-on, --stack-at), grouped by what triggered
 * them and the user code path they came from: "openat, from these 3 places".
 * They are no measure of time, so they stay out of the flame graph.
 */
export function addOrigin(origins: Map<string, OriginStat>, ev: StackEvent) {
  if (!ev.trigger) return
  const label = triggerLabel(ev.trigger)
  const names = stackNames(ev.user ?? [])
  const key = label + '\n' + names.join('\n')
  let o = origins.get(key)
  if (!o) origins.set(key, (o = { key, label, names, count: 0, pids: new Set(), first: ev.ts, last: ev.ts, sample: ev }))
  o.count++
  o.pids.add(ev.pid)
  o.last = ev.ts
  o.sample = ev
}

/** The key joining a syscall event and the stack taken on it */
export function eventKey(tid: number, ts: number): string {
  return `${tid}:${ts}`
}

/** Whether the proxy of an interception (-I) can be reached, from its log */
export interface ProxyState {
  addr: string // HOST:PORT, as the session was started with or as the log says
  status: 'waiting' | 'ok' | 'down' // waiting: no request has gone through yet
  failures: number // connections to it that failed, in all
  lastFail: number // ts (ns) of the latest failure, 0: none
  recovered: number // ts (ns) it became reachable again after failing, 0: never
  // the same two moments on this computer's clock (ms), as the events came:
  // the device's clock may be off, an alert lasts a while from now
  failSeen: number
  recoveredSeen: number
  // interception never started: the app talks to the servers directly and
  // the proxy sees nothing, for the whole session
  notStarted: boolean
  // the errors that came before it, which say why (at most a few)
  reasons: string[]
}

export function newProxyState(addr = ''): ProxyState {
  return {
    addr,
    status: 'waiting',
    failures: 0,
    lastFail: 0,
    recovered: 0,
    failSeen: 0,
    recoveredSeen: 0,
    notStarted: false,
    reasons: [],
  }
}

/** The tracer's word that -I could not be set up, after the error(s) saying why */
const NOT_STARTED = /^\[!\] Interception could not be started/
const MAX_REASONS = 4

/**
 * Follows the proxy from the interception log: a connection to it refused or
 * unanswered puts it down, a request delivered through it puts it back up.
 * Returns whether the state changed.
 */
export function proxyEvent(p: ProxyState, ev: LogEvent): boolean {
  const m = ev.msg
  if (NOT_STARTED.test(m)) {
    if (p.notStarted) return false
    p.notStarted = true
    return true
  }
  // errors before interception is up may be why it does not start
  if (ev.level === 'error' && !p.notStarted && p.status === 'waiting' && p.failures === 0) {
    const r = m.replace(/^\[!\]\s*/, '')
    if (p.reasons.length < MAX_REASONS && !p.reasons.includes(r)) p.reasons.push(r)
  }
  const down =
    /proxy (\S+) unreachable/.exec(m) ??
    /(cannot reach the proxy|did not answer the CONNECT|refused the tunnel)/i.exec(m)
  if (down && (m.startsWith('[bridge]') || /Splice of|Interception of|proxy/i.test(m))) {
    if (down[1] && /:\d+$/.test(down[1])) p.addr = down[1]
    p.status = 'down'
    p.failures++
    p.lastFail = ev.ts
    return true
  }
  if (m.startsWith('[bridge]') && / delivered \(/.test(m)) {
    if (p.status === 'ok') return false
    if (p.status === 'down') p.recovered = ev.ts
    p.status = 'ok'
    return true
  }
  return false
}

/**
 * Requests the app sent again, on a new connection, right after giving up on
 * them: an HTTP/1.1 connection the server had closed while idle, found dead
 * when reused. The first copy is "abandoned", the second is delivered: the
 * request did reach the server. Keyed by method and URL, as the log has them.
 */
export class RetryTracker {
  private keyOf = new Map<string, string>() // bridge request id -> METHOD url
  private gaveUp = new Map<string, { ts: number; seq: number }>() // key -> the abandon
  static readonly WINDOW_NS = 3e9

  /**
   * Returns, for a "queued" line, the seq of the abandon it retries (its row
   * becomes "retried"), and records what it needs from the other lines.
   */
  see(ev: LogEvent): number | null {
    const q = /^\[bridge\] (\d+\.\d+) (?:(\S+) )?(\S+) queued for the proxy/.exec(ev.msg)
    if (q) {
      const key = `${q[2] ?? ''} ${q[3]}`
      this.keyOf.set(q[1], key)
      if (this.keyOf.size > 4096) this.keyOf.delete(this.keyOf.keys().next().value as string)
      const a = this.gaveUp.get(key)
      if (a && ev.ts - a.ts <= RetryTracker.WINDOW_NS) {
        this.gaveUp.delete(key)
        return a.seq
      }
      return null
    }
    const ab = /^\[bridge\] (\d+\.\d+) abandoned/.exec(ev.msg)
    if (ab) {
      const key = this.keyOf.get(ab[1])
      if (key) {
        this.gaveUp.set(key, { ts: ev.ts, seq: ev.seq })
        if (this.gaveUp.size > 1024) this.gaveUp.delete(this.gaveUp.keys().next().value as string)
      }
    }
    return null
  }
}
