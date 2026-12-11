// What the launcher remembers between sessions: the targets traced lately and
// the last choice of what to record, per kind of target. Both live in this
// viewer's localStorage only, and the app works the same without them.

import type { AndroidPackage, Process } from './types'

/** A target picked in the launcher */
export type Choice =
  | { kind: 'proc'; proc: Process }
  | { kind: 'program'; program: string; args: string }
  | { kind: 'app'; serial: string; model: string; pkg: AndroidPackage }

/** A target traced before, as remembered: a process by its name (its PID will
 * have changed), an app by device and package */
export type Recent =
  | { kind: 'proc'; comm: string; ts: number }
  | { kind: 'program'; program: string; args: string; ts: number }
  | { kind: 'app'; serial: string; model: string; pkg: string; ts: number }

/** What to record. The presets of the launcher are views over these flags */
export interface Record {
  syscalls: boolean
  onEvents: boolean
  stackOn: string
  http: boolean
  stacks: boolean
  followForks: boolean
  intercept: boolean
  proxy: string
  serverProxy: string
}

const RECENT = 'eptracer.recent'
const MAX_RECENT = 6

function read<T>(key: string, fallback: T): T {
  try {
    const v = localStorage.getItem(key)
    return v ? (JSON.parse(v) as T) : fallback
  } catch {
    return fallback
  }
}

function write(key: string, v: unknown) {
  try {
    localStorage.setItem(key, JSON.stringify(v))
  } catch {}
}

function same(a: Recent, b: Recent): boolean {
  if (a.kind !== b.kind) return false
  switch (a.kind) {
    case 'proc':
      return a.comm === (b as typeof a).comm
    case 'program':
      return a.program === (b as typeof a).program && a.args === (b as typeof a).args
    case 'app':
      return a.serial === (b as typeof a).serial && a.pkg === (b as typeof a).pkg
  }
}

export function recents(): Recent[] {
  const r = read<Recent[]>(RECENT, [])
  return Array.isArray(r) ? r.filter((x) => x && typeof x.kind === 'string') : []
}

export function remember(c: Choice) {
  const ts = Date.now()
  const r: Recent =
    c.kind === 'proc'
      ? { kind: 'proc', comm: c.proc.comm, ts }
      : c.kind === 'program'
        ? { kind: 'program', program: c.program, args: c.args, ts }
        : { kind: 'app', serial: c.serial, model: c.model, pkg: c.pkg.name, ts }
  write(RECENT, [r, ...recents().filter((x) => !same(x, r))].slice(0, MAX_RECENT))
}

export function forget(r: Recent) {
  write(RECENT, recents().filter((x) => !same(x, r)))
}

/** The last choice of what to record for this kind of target, or the default */
export function loadRecord(android: boolean, defaults: Record): Record {
  const key = android ? 'eptracer.android' : 'eptracer.local'
  const s = read<Partial<Record>>(key, {})
  const r = { ...defaults }
  for (const k of Object.keys(defaults) as (keyof Record)[]) {
    if (typeof s[k] === typeof defaults[k]) (r as any)[k] = s[k]
  }
  if (!r.stackOn) r.stackOn = defaults.stackOn
  return r
}

export function saveRecord(android: boolean, r: Record) {
  const key = android ? 'eptracer.android' : 'eptracer.local'
  // the Android key kept the target too before the launcher: keep it readable
  write(key, { ...read<object>(key, {}), ...r })
}

/** "3 min ago", "yesterday" */
export function ago(ts: number, now = Date.now()): string {
  const s = Math.max(0, (now - ts) / 1000)
  if (s < 60) return 'just now'
  if (s < 3600) return `${Math.floor(s / 60)} min ago`
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`
  if (s < 172800) return 'yesterday'
  return `${Math.floor(s / 86400)} days ago`
}
