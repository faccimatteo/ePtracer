// Application icons, fetched as they are first shown and kept for the session:
// a process's from its desktop entry (one batch per list refresh), an Android
// app's from its APK on the device (a few at a time: each is a round of adb).
import { backend } from './backend'

const known = $state<Record<string, string>>({}) // key -> data URI, '' = none
const asked = new Set<string>()

let pendingFiles: string[] = []
let fileTimer: ReturnType<typeof setTimeout> | null = null

function flushFiles() {
  const files = pendingFiles
  pendingFiles = []
  fileTimer = null
  backend
    .icons(files)
    .then((m) => {
      for (const f of files) known['f:' + f] = m?.[f] ?? ''
    })
    .catch(() => {
      for (const f of files) known['f:' + f] = ''
    })
}

/** The icon of a process, from the file its desktop entry names */
export function fileIcon(file: string | undefined): string {
  if (!file || !backend.available()) return ''
  const k = 'f:' + file
  if (!asked.has(k)) {
    asked.add(k)
    pendingFiles.push(file)
    fileTimer ??= setTimeout(flushFiles, 30)
  }
  return known[k] ?? ''
}

// Each icon is a few rounds of adb, one process each: past 8 at once the
// device link, not the computer, sets the pace (89 apps over Wi-Fi: 39 s at
// 3, 21 s at 8, 18 s at 32), so more would only add processes.
const MAX_ADB = 8
let running = 0
// next: rows on screen, wanted now; later: the rest of the device, fetched
// ahead so the list fills in before it is scrolled to
const next: string[] = []
const later: string[] = []
const jobs = new Map<string, () => Promise<void>>()

function pump() {
  while (running < MAX_ADB) {
    const k = next.shift() ?? later.shift()
    if (k === undefined) return
    const job = jobs.get(k)
    if (!job) continue // done already, through the other queue
    jobs.delete(k)
    running++
    job().finally(() => {
      running--
      pump()
    })
  }
}

function ask(serial: string, pkg: string, now: boolean) {
  const k = 'a:' + serial + ':' + pkg
  if (k in known) return
  if (!jobs.has(k)) {
    if (asked.has(k)) return // fetching
    asked.add(k)
    jobs.set(k, async () => {
      try {
        known[k] = (await backend.androidIcon(serial, pkg)) ?? ''
      } catch {
        known[k] = ''
      }
    })
    ;(now ? next : later).push(k)
  } else if (now) {
    next.push(k) // queued for later, wanted now: ahead of the rest
  }
  pump()
}

/** The launcher icon of an Android app, fetched first when it is on screen */
export function appIcon(serial: string, pkg: string): string {
  if (!backend.available()) return ''
  const k = 'a:' + serial + ':' + pkg
  if (!(k in known)) ask(serial, pkg, true)
  return known[k] ?? ''
}

/** Fetch ahead the icons of a device's apps, in this order */
export function prefetchAppIcons(serial: string, pkgs: string[]) {
  if (!backend.available()) return
  for (const p of pkgs) ask(serial, p, false)
}
