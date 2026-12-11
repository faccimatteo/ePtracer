// The Go side, through the globals Wails injects (window.go, window.runtime).
// Written by hand rather than importing the generated wailsjs/ bindings, so
// the frontend type-checks and builds without a Wails run first.
import type {
  AndroidDevice,
  AndroidInfo,
  AndroidOptions,
  AndroidPackage,
  AndroidPlan,
  AnyEvent,
  End,
  Opened,
  Options,
  Preflight,
  Process,
} from './types'

interface GoApp {
  LocalTracing(): Promise<boolean>
  Preflight(): Promise<Preflight>
  Processes(): Promise<Process[] | null>
  PickProgram(): Promise<string>
  StartSession(o: Options): Promise<string[]>
  StopSession(): Promise<void>
  AndroidDevices(): Promise<AndroidDevice[] | null>
  AndroidInspect(serial: string): Promise<AndroidInfo>
  AndroidPackages(serial: string, withSystem: boolean): Promise<AndroidPackage[] | null>
  AndroidUpstream(o: AndroidOptions): Promise<string>
  AndroidIcon(serial: string, pkg: string): Promise<string>
  Icons(files: string[]): Promise<Record<string, string> | null>
  StartAndroidSession(o: AndroidOptions): Promise<AndroidPlan>
  SaveRecording(suggested: string): Promise<string>
  OpenRecording(): Promise<Opened>
}

interface WailsRuntime {
  EventsOn(name: string, cb: (...data: unknown[]) => void): () => void
  ClipboardSetText(text: string): Promise<boolean>
}

declare global {
  interface Window {
    go?: { main: { App: GoApp } }
    runtime?: WailsRuntime
  }
}

function app(): GoApp {
  const a = window.go?.main?.App
  if (!a) throw new Error('not running inside the ePtracer desktop app (no Wails backend)')
  return a
}

export const backend = {
  localTracing: () => app().LocalTracing(),
  preflight: () => app().Preflight(),
  processes: async () => (await app().Processes()) ?? [],
  pickProgram: () => app().PickProgram(),
  start: (o: Options) => app().StartSession(o),
  stop: () => app().StopSession(),
  androidDevices: async () => (await app().AndroidDevices()) ?? [],
  androidInspect: (serial: string) => app().AndroidInspect(serial),
  androidPackages: async (serial: string, withSystem: boolean) =>
    (await app().AndroidPackages(serial, withSystem)) ?? [],
  androidUpstream: (o: AndroidOptions) => app().AndroidUpstream(o),
  androidIcon: (serial: string, pkg: string) => app().AndroidIcon(serial, pkg),
  icons: (files: string[]) => app().Icons(files),
  startAndroid: (o: AndroidOptions) => app().StartAndroidSession(o),
  saveRecording: (suggested: string) => app().SaveRecording(suggested),
  openRecording: () => app().OpenRecording(),
  available: () => !!window.go?.main?.App,
  copy: (text: string) =>
    window.runtime ? window.runtime.ClipboardSetText(text) : navigator.clipboard.writeText(text),
}

export function onEvents(cb: (batch: AnyEvent[]) => void): () => void {
  return window.runtime?.EventsOn('session:events', (b) => cb(b as AnyEvent[])) ?? (() => {})
}

export function onEnd(cb: (e: End) => void): () => void {
  return window.runtime?.EventsOn('session:end', (e) => cb(e as End)) ?? (() => {})
}
