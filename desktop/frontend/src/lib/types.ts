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
  // the file the frame is in: for every named frame, and with module_off
  // (offset in the file) for the frames without a symbol
  module?: string
  module_off?: string
  file?: string
  line?: number
  inlined?: { sym: string; file?: string; line?: number }[]
}

// Why a stack was taken, when not by sampling (--stack-on, --stack-at). A
// stack on a system call has the timestamp and tid of its syscall event.
export interface StackTrigger {
  kind: 'syscall' | 'signal' | 'probe' | 'http'
  syscall?: string
  nr?: number
  signal?: string
  sig?: number
  code?: number
  to?: number // the pid the signal went to
  at?: string // the --stack-at probe, FILE+OFFSET
  proto?: string // http: http/1.1 or h2
  conn?: number // http: the connection, as in http.message
}

export interface StackEvent extends Envelope {
  type: 'stack'
  pid: number
  tid: number
  cpu: number
  trigger?: StackTrigger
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

// -H: one reassembled HTTP message (request or response)
export interface HttpMessageEvent extends Envelope {
  type: 'http.message'
  id: number
  conn: number // a 64-bit id: as a JS number it is only good for display
  stream?: number // HTTP/2 stream
  kind: 'request' | 'response'
  reply_to?: number // a response: the id of its request
  proto: string // http/1.1, http/2
  source: 'tls' | 'cleartext'
  pid: number
  tid: number
  comm: string
  peer?: { ip: string; port: number }
  method?: string
  url?: string
  status?: number
  reason?: string
  headers: [string, string][]
  body?: string // base64
  body_len?: number
  truncated?: boolean
  complete?: boolean
  decoded?: boolean
  // a request: the ts of the stack taken when it was sent (--stack-on http),
  // to find it with pid
  stack_ts?: number
}

export interface SessionStop extends Envelope {
  type: 'session.stop'
  reason: string
  counters?: Record<string, number>
}

export type AnyEvent =
  | SyscallEvent
  | StackEvent
  | HttpMessageEvent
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
  /** the icon file of its application, for backend.icons */
  icon?: string
}

export interface Options {
  target: 'pid' | 'program'
  pid: number
  program: string
  args: string[]
  syscalls: boolean
  stacks: boolean
  followForks: boolean
  stackOn: string // --stack-on, '' for none
  http: boolean // -H
}

export interface End {
  reason: 'stopped' | 'exited' | 'auth_dismissed' | 'not_authorized' | 'start_failed' | 'recording'
  stopReason?: string
  exitCode: number
  stderr?: string
  message?: string
}

// Android (desktop/internal/android)

export interface AndroidDevice {
  serial: string
  state: string // device, unauthorized, offline
  model: string
  emulator: boolean
}

export interface AndroidInfo {
  serial: string
  model: string
  android: string
  abi: string
  kernel: string
  root: boolean
  rootErr?: string
  binary: string
  pushed: boolean
  binaryErr?: string
  items: CheckItem[] | null
  supported: boolean
}

export interface AndroidPackage {
  name: string
  uid: number
  running: boolean
  system: boolean
}

export interface AndroidOptions {
  serial: string
  package: string
  syscalls: boolean
  stacks: boolean
  stackOn: string
  http: boolean
  intercept: boolean
  proxy: string
  serverProxy: string
  /** the proxy's upstream, set in it before starting (AndroidUpstream); 0: any */
  upstreamPort: number
}

export interface Opened {
  path: string
  events: number
  skipped: number
}

export interface AndroidPlan {
  upstream?: string
  reversed?: number[]
  command: string[]
}

/** What a session traces, whatever the target */
export interface SessionMeta {
  kind: 'local' | 'android' | 'recording'
  label: string
  syscalls: boolean
  stacks: boolean // a Stacks tab: sampled, or taken on events
  http: boolean // -H: an HTTP tab
  intercept: boolean
}
