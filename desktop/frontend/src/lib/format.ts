import type { Frame, StackTrigger, SyscallEvent } from './types'

/** "Stacks on events": what the origin of is worth knowing in a program one
 * does not know (tracer.DefaultStackOn on the Go side) */
export const DEFAULT_STACK_ON = 'openat,execve,mprotect,memfd_create,ptrace,connect,signals'

/** "+12.345s" from the session start */
export function rel(tsNs: number, startMs: number): string {
  const s = tsNs / 1e9 - startMs / 1e3
  return (s < 0 ? '-' : '+') + Math.abs(s).toFixed(3) + 's'
}

export function clock(tsNs: number): string {
  const d = new Date(tsNs / 1e6)
  return d.toLocaleTimeString(undefined, { hour12: false }) + '.' + String(d.getMilliseconds()).padStart(3, '0')
}

export const UNRESOLVED = '[unresolved]'

/** A frame without a symbol, named by its file: "[libart.so]" */
export function isUnnamed(name: string): boolean {
  return name.startsWith('[') && name.endsWith(']')
}

export function basename(p: string): string {
  // "base.apk!/lib/arm64-v8a/libfoo.so" (in an APK) as well as a path
  return p.split(/[/!]/).pop() || p
}

/** The name of a frame for display: symbol, else file+offset, else address */
export function frameName(f: Frame): string {
  if (f.sym) return f.sym
  if (f.module) return `${basename(f.module)}+${f.module_off ?? '?'}`
  return f.addr
}

/**
 * The names of a stack's frames, innermost first, for aggregation. A frame
 * without a symbol is named by its file ("[libart.so]"; [unresolved] when not
 * in a file: JIT code, anonymous memory), and a run of such frames in the same
 * file is one frame: each address apart would split every stack in a
 * different way. The null return address ending some unwinds is dropped.
 */
export function stackNames(frames: Frame[]): string[] {
  const out: string[] = []
  for (let i = 0; i < frames.length; i++) {
    const f = frames[i]
    if (!f.sym && /^0x0*$/.test(f.addr) && i === frames.length - 1) break
    const n = f.sym ?? (f.module ? `[${basename(f.module)}]` : UNRESOLVED)
    if (!f.sym && out[out.length - 1] === n) continue
    out.push(n)
  }
  return out
}

/** What made a stack be taken: "openat", "SIGSEGV", "libfoo.so+0x1234" */
export function triggerLabel(t: StackTrigger): string {
  switch (t.kind) {
    case 'syscall':
      return t.syscall ?? `syscall ${t.nr ?? '?'}`
    case 'signal':
      return t.signal ?? `signal ${t.sig ?? '?'}`
    case 'probe':
      return t.at ? `${basename(t.at.replace(/\+[^+]*$/, ''))}+${t.at.split('+').pop()}` : 'probe'
    case 'http':
      return 'HTTP request'
  }
}

/** --stack-at for a frame: its file and offset, when it has them */
export function stackAtSpec(f: Frame): string | null {
  return f.module && f.module_off && !f.module.includes('!') ? `${f.module}+${f.module_off}` : null
}

export function frameWhere(f: Frame): string {
  if (!f.file) return ''
  const file = f.file.split('/').pop()
  return f.line ? `${file}:${f.line}` : file ?? ''
}

const OPEN_FLAGS: [number, string][] = [
  [0o100, 'O_CREAT'],
  [0o200, 'O_EXCL'],
  [0o1000, 'O_TRUNC'],
  [0o2000, 'O_APPEND'],
  [0o4000, 'O_NONBLOCK'],
  [0o200000, 'O_DIRECTORY'],
  [0o400000, 'O_NOFOLLOW'],
  [0o2000000, 'O_CLOEXEC'],
]

export function openFlags(flags: number): string {
  const acc = ['O_RDONLY', 'O_WRONLY', 'O_RDWR', 'O_ACCMODE'][flags & 3]
  const rest = OPEN_FLAGS.filter(([b]) => flags & b).map(([, n]) => n)
  return [acc, ...rest].join('|')
}

const PROT = ['PROT_READ', 'PROT_WRITE', 'PROT_EXEC']
export function prot(p: number): string {
  if (!p) return 'PROT_NONE'
  return PROT.filter((_, i) => p & (1 << i)).join('|')
}

/** The arguments of a syscall, readable on one line */
export function syscallArgs(ev: SyscallEvent): string {
  const a = ev.args ?? {}
  return Object.entries(a)
    .map(([k, v]) => {
      if (v === null || v === undefined) return `${k}=?`
      if (k === 'flags' && (ev.name === 'open' || ev.name === 'openat') && typeof v === 'number') return `${k}=${openFlags(v)}`
      if (k === 'prot' && typeof v === 'number') return `${k}=${prot(v)}`
      if (k === 'dfd' && v === -100) return `${k}=AT_FDCWD`
      if (typeof v === 'string' && !v.startsWith('0x')) return `${k}=${JSON.stringify(v)}`
      return `${k}=${v}`
    })
    .join(', ')
}

/** The text a filter matches a syscall against */
export function syscallText(ev: SyscallEvent): string {
  return `${ev.name} ${ev.pid} ${ev.tid} ${Object.values(ev.args ?? {}).join(' ')}`.toLowerCase()
}

export function num(n: number): string {
  return n.toLocaleString()
}

/** a process's name: comm is cut to 15 bytes by the kernel ("om.etsy.android"),
 *  so the program name from the command line when comm is its tail */
export function procName(comm: string, cmdline: string): string {
  const argv0 = cmdline.split(' ')[0] ?? ''
  const base = argv0.split('/').pop() ?? ''
  return comm.length >= 15 && base.length > comm.length && base.endsWith(comm) ? base : comm
}

/** how adb reaches a device, from its serial: host:port and the mDNS names
 *  of wireless debugging are over the network */
export function deviceLink(d: { serial: string; emulator?: boolean }): string {
  if (d.emulator) return 'emulator'
  return /:\d+$|\._adb-tls-connect\./.test(d.serial) ? 'Wi-Fi' : 'USB'
}
