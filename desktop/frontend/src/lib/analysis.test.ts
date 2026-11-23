import { describe, expect, it } from 'vitest'
import {
  aggregate,
  newSummary,
  summarize,
  trafficKind,
  trafficText,
  type FuncStat,
  type StackStat,
} from './analysis'
import type { LogEvent, SyscallEvent } from './types'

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
