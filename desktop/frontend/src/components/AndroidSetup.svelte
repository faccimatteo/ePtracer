<script lang="ts">
  import { onMount } from 'svelte'
  import { backend } from '../lib/backend'
  import { session } from '../lib/session.svelte'
  import { DEFAULT_STACK_ON, deviceLink } from '../lib/format'
  import type { AndroidDevice, AndroidInfo, AndroidPackage } from '../lib/types'
  import RecordPanel from './RecordPanel.svelte'

  // the last proxy settings, so they need typing once (this viewer only)
  const SAVED = 'eptracer.android'
  function load(): Record<string, unknown> {
    try {
      return JSON.parse(localStorage.getItem(SAVED) ?? '{}')
    } catch {
      return {}
    }
  }
  const saved = load()

  let devices = $state<AndroidDevice[]>([])
  let devErr = $state('')
  let serial = $state<string>((saved.serial as string) ?? '')
  let info = $state<AndroidInfo | null>(null)
  let inspecting = $state(false)
  let showChecks = $state(false)

  let pkgs = $state<AndroidPackage[]>([])
  let pkgErr = $state('')
  let loadingPkgs = $state(false)
  let query = $state('')
  let withSystem = $state(false)
  let pkg = $state<string>((saved.pkg as string) ?? '')

  let syscalls = $state((saved.syscalls as boolean) ?? false)
  let stacks = $state((saved.stacks as boolean) ?? false)
  let onEvents = $state((saved.onEvents as boolean) ?? false)
  let stackOn = $state((saved.stackOn as string) || DEFAULT_STACK_ON)
  let http = $state((saved.http as boolean) ?? true)
  let intercept = $state((saved.intercept as boolean) ?? false)
  let proxy = $state((saved.proxy as string) ?? '127.0.0.1:8080')
  let serverProxy = $state((saved.serverProxy as string) ?? '')
  let advanced = $state(!!saved.serverProxy)

  // devices come and go (USB, emulators): keep the list current while
  // this screen is shown
  onMount(() => {
    refreshDevices()
    const t = setInterval(() => {
      if (!inspecting) quietRefresh()
    }, 3000)
    return () => clearInterval(t)
  })

  async function quietRefresh() {
    try {
      const now = await backend.androidDevices()
      const key = (ds: AndroidDevice[]) => ds.map((d) => d.serial + d.state).join(',')
      if (key(now) === key(devices)) return
      devices = now
      const ready = now.filter((d) => d.state === 'device')
      if (!ready.some((d) => d.serial === serial)) {
        serial = ready[0]?.serial ?? ''
        info = null
        pkgs = []
      }
      if (serial && info?.serial !== serial) inspect()
    } catch {}
  }

  async function refreshDevices() {
    try {
      devices = await backend.androidDevices()
      devErr = ''
      const ready = devices.filter((d) => d.state === 'device')
      if (!ready.some((d) => d.serial === serial)) serial = ready[0]?.serial ?? ''
      if (serial && info?.serial !== serial) inspect()
    } catch (e) {
      devErr = String(e)
    }
  }

  async function inspect() {
    if (!serial) return
    inspecting = true
    info = null
    pkgs = []
    try {
      info = await backend.androidInspect(serial)
      showChecks = !ready
      if (info.root) loadPackages()
    } finally {
      inspecting = false
    }
  }

  async function loadPackages() {
    if (!serial) return
    loadingPkgs = true
    try {
      pkgs = await backend.androidPackages(serial, withSystem)
      pkgErr = ''
    } catch (e) {
      pkgErr = String(e)
    } finally {
      loadingPkgs = false
    }
  }

  function pickDevice(s: string) {
    if (s === serial) return
    serial = s
    inspect()
  }

  const ready = $derived(!!info && info.root && !info.binaryErr && info.supported)

  const shown = $derived.by(() => {
    const q = query.trim().toLowerCase()
    return pkgs.filter((p) => !q || p.name.toLowerCase().includes(q)).slice(0, 400)
  })

  const hostPort = /^(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+):[0-9]{1,5}$/
  const proxyOk = $derived(!intercept || hostPort.test(proxy.trim()))
  const serverProxyOk = $derived(!intercept || !serverProxy.trim() || hostPort.test(serverProxy.trim()))
  const local = (ep: string) => /^(127\.|localhost:|\[::1\])/.test(ep.trim())

  const canStart = $derived(
    ready && !!pkg && (syscalls || stacks || onEvents || intercept || http) && proxyOk && serverProxyOk,
  )

  function start() {
    try {
      localStorage.setItem(
        SAVED,
        JSON.stringify({ serial, pkg, syscalls, stacks, onEvents, stackOn, http, intercept, proxy, serverProxy: advanced ? serverProxy : '' }),
      )
    } catch {}
    const dev = devices.find((d) => d.serial === serial)
    session.beginAndroid(
      {
        serial,
        package: pkg,
        syscalls,
        stacks,
        stackOn: onEvents ? stackOn.trim() : '',
        http,
        intercept,
        proxy: proxy.trim(),
        serverProxy: advanced ? serverProxy.trim() : '',
      },
      dev?.model || serial,
    )
  }

  const pkgRunning = $derived(!!pkgs.find((p) => p.name === pkg)?.running)
  const blocker = $derived(
    !devices.length
      ? 'Connect a device with USB debugging on.'
      : inspecting
        ? 'Checking the device…'
        : !ready
          ? 'This device cannot trace: see the checks.'
          : !pkg
            ? 'Pick an app to trace.'
            : !(syscalls || stacks || onEvents || intercept || http)
              ? 'Turn on at least one kind of recording.'
              : !proxyOk || !serverProxyOk
                ? 'The proxy must be HOST:PORT.'
                : '',
  )
</script>

<div class="page">
  <section class="main">
    <header>
      <h1>Trace an Android app</h1>
      <p class="lede">A rooted device over adb. Every process of the app is traced, the ones already running and the ones it starts later.</p>
    </header>

    <div class="devices">
      {#each devices as d (d.serial)}
        <button class="dev" class:on={d.serial === serial} disabled={d.state !== 'device'} onclick={() => pickDevice(d.serial)} title={d.serial}>
          <svg viewBox="0 0 16 16" aria-hidden="true"><rect x="4" y="1.5" width="8" height="13" rx="1.6" /><path d="M7 12.5h2" /></svg>
          <span>
            <b>{d.model || d.serial}</b>
            <small>
              {d.state === 'device' ? deviceLink(d) : d.state === 'unauthorized' ? 'accept the USB debugging prompt' : d.state}
            </small>
          </span>
        </button>
      {:else}
        <div class="nodev">
          {#if devErr}<span class="fail">{devErr}</span>{:else}No device. Connect one with USB debugging on, or start an emulator.{/if}
        </div>
      {/each}
      <button class="ghost refresh" onclick={refreshDevices} title="Look for devices again">Refresh</button>
    </div>

    {#if inspecting}
      <p class="status muted">Checking the device: root, ePtracer, kernel…</p>
    {:else if info}
      <p class="status">
        {#if ready}
          <span class="tag ok">Ready</span>
        {:else if !info.root}
          <span class="tag fail">No root</span> <span class="selectable">{info.rootErr ?? ''}</span>
        {:else if info.binaryErr}
          <span class="tag fail">Not ready</span> <span class="selectable">{info.binaryErr}</span>
        {:else}
          <span class="tag fail">Not supported</span>
        {/if}
        <span class="muted">Android {info.android} · {info.abi} · kernel {info.kernel.split('-')[0]}{info.pushed ? ' · ePtracer installed' : ''}</span>
        {#if info.items?.length}
          <button class="link" onclick={() => (showChecks = !showChecks)}>{showChecks ? 'Hide checks' : 'Show checks'}</button>
        {/if}
      </p>
      {#if showChecks && info.items}
        <div class="checks">
          {#each info.items as it}
            <div class="check">
              <span class="tag {it.status}">{it.status}</span>
              <b>{it.name}</b>
              <span class="muted selectable">{it.detail}</span>
            </div>
          {/each}
        </div>
      {/if}
    {/if}

    <div class="toolbar">
      <input type="search" placeholder="Search apps by package name" bind:value={query} disabled={!ready} />
      <label class="check-inline"><input type="checkbox" class="switch" bind:checked={withSystem} onchange={loadPackages} disabled={!ready} /> System apps</label>
      <button class="ghost" onclick={loadPackages} disabled={!ready}>Refresh</button>
    </div>
    {#if pkgErr}<p class="banner fail">{pkgErr}</p>{/if}
    <div class="list">
      {#if !ready}
        <div class="empty">{inspecting ? '' : 'Pick a ready device first.'}</div>
      {:else}
        <table class="grid">
          <thead><tr><th>App</th><th class="uid">UID</th><th class="state">State</th></tr></thead>
          <tbody>
            {#each shown as p (p.name)}
              <tr class:sel={pkg === p.name} onclick={() => (pkg = p.name)} ondblclick={() => { pkg = p.name; if (canStart) start() }}>
                <td class="mono app">{p.name}</td>
                <td class="mono muted uid">{p.uid}</td>
                <td class="state">
                  {#if p.running}<span class="tag ok">running</span>{/if}
                  {#if p.system}<span class="tag">system</span>{/if}
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
        {#if loadingPkgs}<div class="empty">Loading apps…</div>
        {:else if !shown.length}<div class="empty">No app matches.</div>{/if}
      {/if}
    </div>
  </section>

  <RecordPanel
    targetText={pkg}
    targetHint={!pkg ? '' : pkgRunning ? 'running: traced as it is' : 'not running: started when tracing begins'}
    ready={canStart}
    {blocker}
    onstart={start}
  >
    <label class="opt">
      <input type="checkbox" class="switch" bind:checked={syscalls} />
      <span><b>System calls</b><small>Files opened, memory mapped, processes started</small></span>
    </label>
    <label class="opt">
      <input type="checkbox" class="switch" bind:checked={http} />
      <span><b>HTTP traffic</b><small>Requests and responses, TLS included, read inside the app: pinning does not matter</small></span>
    </label>
    <label class="opt">
      <input type="checkbox" class="switch" bind:checked={intercept} />
      <span>
        <b>Through your proxy</b>
        <small>Your HTTP proxy shows, holds and edits the app's requests. TLS is spliced: pinning holds, no CA to install</small>
        {#if intercept}
          <span class="field">
            <label for="proxy">Proxy address</label>
            <input id="proxy" type="text" class="mono" class:bad={!proxyOk} bind:value={proxy} placeholder="127.0.0.1:8080" />
            {#if local(proxy)}
              <small>The proxy on this computer, reached over USB/adb: no shared Wi-Fi and no firewall rule needed. Leave its listener on 127.0.0.1.</small>
            {:else}
              <small>A proxy on another machine, as the device reaches it over the network. For a proxy on this computer, 127.0.0.1:PORT is simpler.</small>
            {/if}
            <button class="link adv" onclick={(e) => { e.preventDefault(); advanced = !advanced }}>{advanced ? '▾' : '▸'} Servers only a proxy can reach</button>
            {#if advanced}
              <label for="sproxy">Server proxy (optional)</label>
              <input id="sproxy" type="text" class="mono" class:bad={!serverProxyOk} bind:value={serverProxy} placeholder="127.0.0.1:8090" />
              <small>For a test environment behind a VPN. It must pass TLS through untouched.</small>
            {/if}
          </span>
        {/if}
      </span>
    </label>
    <label class="opt">
      <input type="checkbox" class="switch" bind:checked={stacks} />
      <span><b>Where time goes</b><small>Sampled stacks of the app's native code and the kernel</small></span>
    </label>
    <label class="opt">
      <input type="checkbox" class="switch" bind:checked={onEvents} />
      <span>
        <b>Who did it</b>
        <small>The stack at each file open, program run, memory made executable, ptrace, connection and crash</small>
        {#if onEvents}
          <input class="mono events" type="text" bind:value={stackOn} aria-label="Events to take the stack at" title="System calls by name, and 'signals' for the fault signals" />
        {/if}
      </span>
    </label>
  </RecordPanel>
</div>

<style>
  .page { display: grid; grid-template-columns: minmax(0, 1fr) 340px; flex: 1; min-height: 0; }
  .main { display: flex; flex-direction: column; gap: 14px; padding: 22px 24px 18px; min-width: 0; min-height: 0; }
  .lede { margin: 6px 0 0; color: var(--ink-2); }
  .devices { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
  .dev { display: flex; align-items: center; gap: 10px; text-align: left; padding: 8px 14px 8px 10px; border-radius: var(--radius); background: var(--surface); border-color: var(--line); }
  .dev svg { width: 20px; height: 20px; fill: none; stroke: var(--ink-3); stroke-width: 1.3; stroke-linecap: round; }
  .dev span { display: flex; flex-direction: column; line-height: 1.3; }
  .dev small { color: var(--ink-3); font-size: var(--t-sm); font-weight: 450; }
  .dev.on { border-color: var(--accent); box-shadow: inset 0 0 0 1px var(--accent); background: var(--accent-soft); }
  .dev.on svg { stroke: var(--accent); }
  .nodev { color: var(--ink-3); }
  .refresh { margin-left: auto; }
  .status { margin: 0; display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  .banner { margin: 0; padding: 8px 12px; border-radius: var(--radius); background: var(--fail-soft); }
  .checks { display: flex; flex-direction: column; gap: 6px; padding: 12px 14px; background: var(--surface); border: 1px solid var(--line); border-radius: var(--radius); }
  .check { display: grid; grid-template-columns: 52px 120px minmax(0, 1fr); gap: 10px; align-items: baseline; font-size: var(--t-sm); }
  .check .tag { justify-self: start; }
  .toolbar { display: flex; align-items: center; gap: 10px; }
  .toolbar input[type='search'] { flex: 1; }
  .check-inline { display: flex; align-items: center; gap: 7px; color: var(--ink-2); cursor: pointer; white-space: nowrap; }
  .list { flex: 1; min-height: 160px; overflow: auto; background: var(--surface); border: 1px solid var(--line); border-radius: var(--radius); }
  .list tr { cursor: pointer; }
  .app { font-size: 12.5px; }
  .uid { width: 90px; }
  .state { width: 150px; }
  .state .tag + .tag { margin-left: 4px; }
  .opt { display: flex; gap: 12px; align-items: flex-start; padding: 11px 0; border-bottom: 1px solid var(--line); cursor: pointer; }
  .opt:last-child { border-bottom: none; }
  .opt > span { display: flex; flex-direction: column; gap: 2px; min-width: 0; flex: 1; }
  .opt b { font-weight: 580; }
  .opt small { color: var(--ink-3); font-size: var(--t-sm); line-height: 1.4; }
  .events { margin-top: 6px; width: 100%; font-size: 11.5px; }
  .field { display: flex; flex-direction: column; gap: 4px; margin-top: 8px; }
  .field label { font-size: var(--t-sm); font-weight: 560; color: var(--ink-2); }
  .field .adv { align-self: flex-start; font-size: var(--t-sm); margin-top: 4px; }
</style>
