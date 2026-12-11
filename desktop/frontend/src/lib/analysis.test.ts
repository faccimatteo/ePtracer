import { describe, expect, it } from 'vitest'
import {
  addOrigin,
  aggregate,
  eventKey,
  newSummary,
  summarize,
  trafficKind,
  newProxyState,
  proxyEvent,
  RetryTracker,
  trafficText,
  type FuncStat,
  type OriginStat,
  type StackStat,
} from './analysis'
import { deviceLink, procName, stackAtSpec, triggerLabel } from './format'
import type { LogEvent, StackEvent, SyscallEvent } from './types'

let seq = 0
const sc = (name: string, args: SyscallEvent['args'], ts = 1_000_000_000, pid = 10): SyscallEvent => ({
  v: 1, seq: ++seq, ts, type: 'syscall', pid, tid: pid, name, args,
})
const log = (msg: string, level = 'info'): LogEvent => ({ v: 1, seq: ++seq, ts: 0, type: 'log', level, msg })

describe('summarize', () => {
  it('counts files, and what was opened for writing', () => {
    const sum = newSummary()
    summarize(sum, sc('openat', { dfd: -100, filename: '/data/x.xml', flags: 577, mode: 0 }))
    summarize(sum, sc('openat', { dfd: -100, filename: '/data/x.xml', flags: 0o2000000, mode: 0 }, 1e9, 11))
    summarize(sum, sc('openat', { dfd: 5, filename: 'rel/y', flags: 0, mode: 0 }))
    const x = sum.files.get('/data/x.xml')!
    expect([x.opens, x.writes, x.pids.size, x.relative]).toEqual([2, 1, 2, false])
    expect(sum.files.get('rel/y')!.relative).toBe(true)
  })

  it('flags executable memory, writable and anonymous first', () => {
    const sum = newSummary()
    summarize(sum, sc('mmap', { addr: '0x0', length: 4096, prot: 7, flags: 34, fd: -1, off: 0 }))
    summarize(sum, sc('mprotect', { addr: '0x7f00', len: 8192, prot: 5 }))
    summarize(sum, sc('mprotect', { addr: '0x7f00', len: 8192, prot: 3 })) // no PROT_EXEC
    expect(sum.execMemory.map((n) => n.what)).toEqual([
      '0x0 · 4096 bytes · writable and executable · anonymous',
      '0x7f00 · 8192 bytes · executable',
    ])
  })

  it('lists programs and privileged calls, counts per second', () => {
    const sum = newSummary()
    summarize(sum, sc('execve', { filename: '/system/bin/sh', argv: '0x1', envp: '0x2' }, 2e9))
    summarize(sum, sc('setuid', { uid: 0 }, 2.5e9))
    summarize(sum, sc('read', { fd: 3, buf: '0x1', count: 1 }, 3e9))
    expect(sum.programs[0].what).toBe('/system/bin/sh')
    expect(sum.privileges[0]).toMatchObject({ name: 'setuid', what: 'uid=0' })
    expect([...sum.perSecond.entries()]).toEqual([
      [2, 2],
      [3, 1],
    ])
  })
})

describe('aggregate', () => {
  it('counts self and total once per sample, groups identical stacks', () => {
    const funcs = new Map<string, FuncStat>()
    const stacks = new Map<string, StackStat>()
    const recursive = [{ addr: '1', sym: 'f' }, { addr: '2', sym: 'f' }, { addr: '3', sym: 'main' }]
    aggregate(recursive, 7, funcs, stacks)
    aggregate(recursive, 8, funcs, stacks)
    aggregate([{ addr: '4', sym: 'g' }, { addr: '3', sym: 'main' }], 7, funcs, stacks)
    expect(funcs.get('f')).toEqual({ name: 'f', self: 2, total: 2 }) // not 4: recursion counts once
    expect(funcs.get('main')).toEqual({ name: 'main', self: 0, total: 3 })
    expect(stacks.size).toBe(2)
    expect([...stacks.values()][0]).toMatchObject({ count: 2, frames: ['f', 'f', 'main'] })
    expect([...stacks.values()][0].pids).toEqual(new Set([7, 8]))
  })

  it('ignores a stack with nothing left once cleaned', () => {
    const funcs = new Map<string, FuncStat>()
    const stacks = new Map<string, StackStat>()
    aggregate([{ addr: '0x0' }], 1, funcs, stacks)
    expect(stacks.size).toBe(0)
  })
})

describe('traffic', () => {
  // real lines from a splice session against an Android app
  it('sorts the interception log lines', () => {
    const cases: [string, string, string | null][] = [
      ['[>] intercept internetbankingtest.example.com:443  TLS  pid=25939 comm=DefaultDispatch  via splice', 'info', 'connection'],
      ['[bridge] 1.0 POST internetbankingtest.example.com/SMAP/getServiceConfigurationPublic queued for the proxy', 'info', 'request'],
      ['[bridge] 1.0 internetbankingtest.example.com/SMAP/getServiceConfigurationPublic delivered (575 bytes)', 'info', 'delivered'],
      ['[bridge] 1.0 dropped: the proxy answered the app itself', 'info', 'dropped'],
      ['[bridge] 2.0 abandoned by the app', 'info', 'dropped'],
      ['[bridge] 3: proxy 192.168.0.20:8080 unreachable (connect 192.168.0.20:8080: Connection refused), connection closed', 'info', 'problem'],
      ['[bridge] 1 graph.example.com: no captured key opens its records (TLS 1.3, ...)', 'info', 'info'],
      ['[!] Splice of tracker.example.net:443: the server cannot be reached', 'error', 'problem'],
      ['[bridge] 1: the keys came late, records are opened from now on', 'info', 'info'],
      ['[+] Tracing every process of com.example (uid 10366)', 'info', null],
    ]
    for (const [msg, level, want] of cases) expect(trafficKind(log(msg, level)), msg).toBe(want)
  })

  it('shortens the text', () => {
    expect(trafficText('[bridge] 1.0 dropped')).toBe('1.0 dropped')
    expect(trafficText('[>] intercept host:443  TLS  pid=1')).toBe('host:443  TLS  pid=1')
  })
})

describe('stacks on events', () => {
  const st = (ts: number, trigger: StackEvent['trigger'], user: StackEvent['user']): StackEvent => ({
    v: 1, seq: ts, ts, type: 'stack', pid: 7, tid: 8, cpu: 0, kernel: [], trigger, user,
  })

  it('groups by event and code path, keeping the latest', () => {
    const origins = new Map<string, OriginStat>()
    const fromSave = [{ addr: '0x1', sym: '__openat' }, { addr: '0x2', sym: 'save' }, { addr: '0x0' }]
    const fromGuard = [{ addr: '0x1', sym: '__openat' }, { addr: '0x9', module: '/data/app/x/lib/arm64/libguard.so', module_off: '0x1a2f0' }]
    addOrigin(origins, st(1, { kind: 'syscall', syscall: 'openat', nr: 56 }, fromSave))
    addOrigin(origins, st(2, { kind: 'syscall', syscall: 'openat', nr: 56 }, fromSave))
    addOrigin(origins, st(3, { kind: 'syscall', syscall: 'openat', nr: 56 }, fromGuard))
    addOrigin(origins, st(4, { kind: 'signal', signal: 'SIGSEGV', sig: 11, code: 1, to: 8 }, fromGuard))
    addOrigin(origins, st(5, undefined, fromSave)) // a sample: not an origin
    const list = [...origins.values()].sort((a, b) => b.count - a.count)
    expect(list.map((o) => [o.label, o.names.join(' < '), o.count])).toEqual([
      ['openat', '__openat < save', 2],
      ['openat', '__openat < [libguard.so]', 1],
      ['SIGSEGV', '__openat < [libguard.so]', 1],
    ])
    expect(list[0].first).toBe(1)
    expect(list[0].sample.ts).toBe(2)
  })

  it('labels every kind of trigger', () => {
    expect(triggerLabel({ kind: 'syscall', nr: 999 })).toBe('syscall 999')
    expect(triggerLabel({ kind: 'signal', sig: 5, signal: 'SIGTRAP' })).toBe('SIGTRAP')
    expect(triggerLabel({ kind: 'probe', at: '/system/lib64/libfoo.so+0x1234' })).toBe('libfoo.so+0x1234')
  })

  it('joins a syscall and its stack by tid and timestamp', () => {
    expect(eventKey(8, 1795516080125454701)).toBe(eventKey(8, 1795516080125454701))
    expect(eventKey(8, 1)).not.toBe(eventKey(9, 1))
  })

  it('offers --stack-at only for a file offset', () => {
    expect(stackAtSpec({ addr: '0x9', module: '/system/lib64/libfoo.so', module_off: '0x10' })).toBe('/system/lib64/libfoo.so+0x10')
    expect(stackAtSpec({ addr: '0x9', sym: 'f' })).toBeNull()
  })
})

describe('processes', () => {
  it('names an app by its command line when the kernel cut the name', () => {
    expect(procName('om.etsy.android', 'com.etsy.android')).toBe('com.etsy.android')
    expect(procName('main', 'zygote64')).toBe('main')
    expect(procName('sleep', '/system/bin/sleep 1')).toBe('sleep')
  })
})

describe('devices', () => {
  it('tells USB from Wi-Fi and emulators', () => {
    expect(deviceLink({ serial: '0A1B2C3D4E5F' })).toBe('USB')
    expect(deviceLink({ serial: '192.168.0.50:5555' })).toBe('Wi-Fi')
    expect(deviceLink({ serial: 'adb-0A1B2C3D4E5F-x._adb-tls-connect._tcp' })).toBe('Wi-Fi')
    expect(deviceLink({ serial: 'emulator-5554', emulator: true })).toBe('emulator')
  })

describe('proxy', () => {
  const at = (msg: string, ts: number, seq = ts) => ({ ...log(msg, 'info'), ts, seq })
  it('is down while it refuses connections, back up at the next delivery', () => {
    const p = newProxyState('192.168.0.20:8080')
    expect(p.status).toBe('waiting')
    expect(proxyEvent(p, at('[bridge] 3: proxy 192.168.0.20:8080 unreachable (connect 192.168.0.20:8080: Connection refused), connection closed', 10))).toBe(true)
    expect(proxyEvent(p, at('[bridge] 4: proxy 192.168.0.20:8080 unreachable (connect 192.168.0.20:8080: Connection refused), connection closed', 20))).toBe(true)
    expect(p).toMatchObject({ status: 'down', failures: 2, lastFail: 20, recovered: 0 })
    expect(proxyEvent(p, at('[bridge] 5.0 POST api.example.com/v1/login queued for the proxy', 30))).toBe(false)
    expect(proxyEvent(p, at('[bridge] 5.0 api.example.com/v1/login delivered (512 bytes)', 40))).toBe(true)
    expect(p).toMatchObject({ status: 'ok', recovered: 40 })
    expect(proxyEvent(p, at('[bridge] 5.1 api.example.com/v1/me delivered (90 bytes)', 50))).toBe(false)
  })

  it('knows when interception never started, and why', () => {
    const p = newProxyState('127.0.0.1:8082')
    const err = (msg: string, ts: number) => ({ ...log(msg, 'error'), ts, seq: ts })
    expect(proxyEvent(p, err('[!] TLS splice: cannot listen on 127.0.0.1:8082 for the proxy', 1))).toBe(false)
    expect(proxyEvent(p, err('[!] Interception could not be started, the traced process keeps talking to the network directly', 2))).toBe(true)
    expect(p).toMatchObject({ notStarted: true, reasons: ['TLS splice: cannot listen on 127.0.0.1:8082 for the proxy'] })
    // errors after it are not reasons
    proxyEvent(p, err('[!] Splice of api.example.com:443: the server cannot be reached', 3))
    expect(p.reasons).toHaveLength(1)
  })

  it('takes a request sent again on a new connection for one, not a loss', () => {
    const r = new RetryTracker()
    const url = 'chat.example.com/api/agents?…'
    expect(r.see(at(`[bridge] 110.1 GET ${url} queued for the proxy`, 1e9, 1))).toBeNull()
    expect(r.see(at('[bridge] 110.1 abandoned by the app', 1.06e9, 2))).toBeNull()
    expect(r.see(at(`[bridge] 112.0 GET ${url} queued for the proxy`, 1.09e9, 3))).toBe(2)
    // the same request much later is a new one
    expect(r.see(at('[bridge] 113.0 abandoned by the app', 2e9, 4))).toBeNull()
    expect(r.see(at(`[bridge] 120.1 GET ${url} queued for the proxy`, 9e9, 5))).toBeNull()
  })

  it('does not count a late copy from the proxy as one more lost request', () => {
    expect(trafficKind(log('[bridge] GET chat.example.com/api/agents refused: the app abandoned it', 'info'))).toBe('info')
    expect(trafficKind(log('[bridge] 2.0 refused: already delivered (duplicate)', 'info'))).toBe('info')
  })
})
})
