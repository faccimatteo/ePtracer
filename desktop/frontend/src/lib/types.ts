// The --json event stream (docs/design/machine-interface.md) and the Go
// backend's types (desktop/internal/tracer).

export interface Envelope {
  v: number
  seq: number
  ts: number // ns since the epoch
  type: string
}

export interface SyscallEvent extends Envelope {
  type: 'syscall'
  pid: number
  tid: number
  name: string
  args: Record<string, string | number | null>
  raw?: string[]
}

export interface Frame {
  addr: string
  sym?: string
  sym_addr?: string
  off?: string
  file?: string
  line?: number
  inlined?: { sym: string; file?: string; line?: number }[]
}

export interface StackEvent extends Envelope {
  type: 'stack'
  pid: number
  tid: number
  cpu: number
  kernel: Frame[]
  user: Frame[]
}

export interface ProcessEvent extends Envelope {
  type: 'process.start' | 'process.exec' | 'process.exit'
  pid: number
  ppid?: number
  comm: string
  via?: string
  cmdline?: string[]
  exit_code?: number
  signal?: number
}

export interface LogEvent extends Envelope {
  type: 'log'
  level: string
  msg: string
  file?: string
  line?: number
}

export interface SessionStart extends Envelope {
  type: 'session.start'
  version?: string
  kernel?: string
  arch?: string
  modes?: string[]
  tracer_pid?: number
}

export interface SessionStop extends Envelope {
  type: 'session.stop'
  reason: string
  counters?: Record<string, number>
}

export type AnyEvent =
  | SyscallEvent
  | StackEvent
  | ProcessEvent
  | LogEvent
  | SessionStart
  | SessionStop
  | (Envelope & Record<string, unknown>)

export interface CheckItem {
  name: string
  status: 'ok' | 'warn' | 'fail'
  detail: string
}

export interface Preflight {
  binary: string
  binaryErr?: string
  items: CheckItem[] | null
  supported: boolean
  complete: boolean
  elevation: { mode: 'root' | 'pkexec' | 'none'; agentHint?: string; manual?: string }
}

export interface Process {
  pid: number
  ppid: number
  comm: string
  cmdline: string
  exe?: string
  user: string
  uid: number
  mine: boolean
}

export interface Options {
  target: 'pid' | 'program'
  pid: number
  program: string
  args: string[]
  syscalls: boolean
  stacks: boolean
  followForks: boolean
}

export interface End {
  reason: 'stopped' | 'exited' | 'auth_dismissed' | 'not_authorized' | 'start_failed'
  stopReason?: string
  exitCode: number
  stderr?: string
  message?: string
}
