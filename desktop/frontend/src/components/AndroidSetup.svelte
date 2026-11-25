<script lang="ts">
  import { onMount } from 'svelte'
  import { backend } from '../lib/backend'
  import { session } from '../lib/session.svelte'
  import { DEFAULT_STACK_ON, deviceLink } from '../lib/format'
  import type { AndroidDevice, AndroidInfo, AndroidPackage } from '../lib/types'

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
    ready && !!pkg && (syscalls || stacks || onEvents || intercept) && proxyOk && serverProxyOk,
  )

  function start() {
    try {
      localStorage.setItem(
        SAVED,
        JSON.stringify({ serial, pkg, syscalls, stacks, onEvents, stackOn, intercept, proxy, serverProxy: advanced ? serverProxy : '' }),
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
        intercept,
        proxy: proxy.trim(),
        serverProxy: advanced ? serverProxy.trim() : '',
      },
      dev?.model || serial,
    )
  }
</script>

<div class="setup">
  <!-- 1. the device -->
  <section class="card">
    <div class="row">
      <h2>1 · Device</h2>
      {#if devErr}
        <span class="fail">{devErr}</span>
      {:else if !devices.length}
        <span class="muted">no device: connect one with USB debugging on, or start an emulator</span>
      {/if}
      <button class="right" onclick={refreshDevices}>Refresh</button>
    </div>
    {#if devices.length}
      <div class="devices">
        {#each devices as d (d.serial)}
          <button
            class="dev"
            class:on={d.serial === serial}
            disabled={d.state !== 'device'}
            onclick={() => pickDevice(d.serial)}
            title={d.serial}
          >
            <b>{d.model || d.serial}</b>
            <span class="muted small">
              {d.state === 'device' ? deviceLink(d) : d.state === 'unauthorized' ? 'accept the USB debugging prompt on the device' : d.state}
            </span>
          </button>
        {/each}
      </div>
    {/if}
    {#if inspecting}
      <p class="muted small">Checking the device: root, ePtracer, kernel…</p>
    {:else if info}
      <div class="row status">
        <span class="muted small">Android {info.android} · {info.abi} · kernel {info.kernel.split('-')[0]}</span>
        {#if ready}
          <span class="ok">✓ ready to trace</span>
        {:else if !info.root}
          <span class="fail">✕ {info.rootErr ?? 'no root'}</span>
        {:else if info.binaryErr}
          <span class="fail">✕ {info.binaryErr}</span>
        {:else}
          <span class="fail">✕ this device cannot run ePtracer</span>
        {/if}
        {#if info.pushed}<span class="muted small">(ePtracer installed on the device)</span>{/if}
        {#if info.items?.length}
          <button class="link" onclick={() => (showChecks = !showChecks)}>{showChecks ? 'hide details' : 'details'}</button>
        {/if}
      </div>
      {#if showChecks && info.items}
        <table class="checks">
          <tbody>
            {#each info.items as it}
              <tr>
                <td class={it.status}>{it.status === 'ok' ? '✓' : it.status === 'warn' ? '!' : '✕'}</td>
                <td>{it.name}</td>
                <td class="muted selectable">{it.detail}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      {/if}
    {/if}
  </section>

  <!-- 2. the app -->
  <section class="card grow">
    <div class="row">
      <h2>2 · App</h2>
      {#if pkg}<span class="mono small picked">{pkg}</span>{/if}
    </div>
    {#if !ready}
      <div class="empty">{inspecting ? '' : 'Pick a ready device first.'}</div>
    {:else}
      <div class="row">
        <input type="search" placeholder="Search by package name" bind:value={query} />
        <label><input type="checkbox" bind:checked={withSystem} onchange={loadPackages} /> system apps</label>
        <button onclick={loadPackages}>Refresh</button>
      </div>
      {#if pkgErr}<p class="fail">{pkgErr}</p>{/if}
      <div class="plist">
        <table class="grid">
          <thead><tr><th>Package</th><th>UID</th><th></th></tr></thead>
          <tbody>
            {#each shown as p (p.name)}
              <tr class:sel={pkg === p.name} onclick={() => (pkg = p.name)} ondblclick={() => { pkg = p.name; if (canStart) start() }}>
                <td class="mono">{p.name}</td>
                <td class="mono muted">{p.uid}</td>
                <td>
                  {#if p.running}<span class="tag ok">running</span>{/if}
                  {#if p.system}<span class="tag">system</span>{/if}
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
        {#if loadingPkgs}<div class="empty">Loading apps…</div>
        {:else if !shown.length}<div class="empty">No app matches.</div>{/if}
      </div>
      <p class="muted small">
        Every process of the app is traced, the ones already running and the ones it starts later.
        {#if pkg && !pkgs.find((p) => p.name === pkg)?.running}
          <b>{pkg}</b> is not running: it is started as soon as tracing begins.
        {/if}
      </p>
    {/if}
  </section>

  <!-- 3. what to see -->
  <section class="card">
    <h2>3 · What to see</h2>
    <div class="modes">
      <label class="mode">
        <input type="checkbox" bind:checked={intercept} />
        <div>
          <b>HTTP(S) traffic in your proxy</b>
          <span class="muted">Burp or Caido sees, holds and edits the app's requests. Certificate pinning keeps working: no CA to install.</span>
        </div>
      </label>
      <label class="mode">
        <input type="checkbox" bind:checked={syscalls} />
        <div><b>System calls</b><span class="muted">files opened, memory mapped, processes started…</span></div>
      </label>
      <label class="mode">
        <input type="checkbox" bind:checked={stacks} />
        <div><b>Stack traces</b><span class="muted">sampled call stacks of the app's native code and the kernel</span></div>
      </label>
      <label class="mode">
        <input type="checkbox" bind:checked={onEvents} />
        <div>
          <b>Who did it</b>
          <span class="muted">the stack at each file open, program run, memory made executable, ptrace, connection and crash (root and debugger checks, unpacking)</span>
          {#if onEvents}
            <input class="mono events" type="text" bind:value={stackOn} title="system calls by name, and 'signals' for the fault signals" />
          {/if}
        </div>
      </label>
    </div>

    {#if intercept}
      <div class="proxy">
        <label for="proxy">Proxy (as the device reaches it)</label>
        <div class="row">
          <input id="proxy" type="text" class="mono" class:bad={!proxyOk} bind:value={proxy} placeholder="127.0.0.1:8080" />
          <span class="muted small">
            {#if local(proxy)}
              a proxy on this computer: the app maps the port to the device (adb reverse)
            {:else}
              a proxy on the network, e.g. this computer's Wi-Fi address and Burp's listener
            {/if}
          </span>
        </div>
        <button class="link" onclick={() => (advanced = !advanced)}>{advanced ? '▾' : '▸'} servers only a proxy can reach</button>
        {#if advanced}
          <label for="sproxy">Server proxy (optional)</label>
          <div class="row">
            <input id="sproxy" type="text" class="mono" class:bad={!serverProxyOk} bind:value={serverProxy} placeholder="127.0.0.1:8090" />
            <span class="muted small">
              for a test environment behind a VPN: ePtracer reaches the servers through it, by host name. It must let TLS through
              untouched (Burp: TLS pass through).
            </span>
          </div>
        {/if}
      </div>
    {/if}

    <div class="row end">
      {#if session.error}<span class="fail selectable">{session.error}</span>{/if}
      <button class="primary" disabled={!canStart} onclick={start}>Start tracing</button>
    </div>
  </section>
</div>

<style>
  .events { margin-top: 6px; width: 100%; font-size: 12px; }
  .setup {
    display: grid;
    grid-template-rows: auto 1fr auto;
    gap: 14px;
    padding: 16px 18px;
    min-height: 0;
    flex: 1;
    max-width: 1100px;
    width: 100%;
    margin: 0 auto;
    overflow: auto;
  }
  .grow { display: flex; flex-direction: column; min-height: 220px; }
  .row { display: flex; align-items: center; gap: 12px; margin-bottom: 10px; flex-wrap: wrap; }
  .row h2 { margin: 0; }
  .row.end { justify-content: flex-end; margin: 14px 0 0; }
  .row.status { margin: 10px 0 0; }
  .row input[type='search'] { flex: 1; min-width: 200px; }
  .right { margin-left: auto; }
  .small { font-size: 12.5px; }
  .picked { color: var(--accent); }
  button.link { background: none; border: none; color: var(--accent); padding: 0; text-align: left; }
  .devices { display: flex; gap: 8px; flex-wrap: wrap; }
  .dev { display: flex; flex-direction: column; align-items: flex-start; gap: 2px; padding: 8px 14px; min-width: 180px; }
  .dev.on { border-color: var(--accent); background: var(--row-sel); }
  .checks { margin-top: 10px; border-collapse: collapse; font-size: 13px; }
  .checks td { padding: 2px 12px 2px 0; }
  .plist { flex: 1; overflow: auto; border: 1px solid var(--border); border-radius: 8px; min-height: 160px; }
  .plist tr { cursor: pointer; }
  .tag { font-size: 11px; padding: 1px 7px; border-radius: 999px; border: 1px solid var(--border); margin-right: 4px; }
  .tag.ok { border-color: var(--ok); }
  .modes { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 10px; }
  .mode { display: flex; gap: 10px; align-items: flex-start; padding: 10px; border: 1px solid var(--border); border-radius: 8px; cursor: pointer; }
  .mode div { display: flex; flex-direction: column; }
  .mode span { font-size: 12.5px; }
  .proxy { display: flex; flex-direction: column; gap: 6px; margin-top: 14px; }
  .proxy label { font-size: 12px; color: var(--muted); }
  .proxy .row { margin: 0; flex-wrap: nowrap; }
  .proxy input { width: 220px; flex: none; }
  .proxy .small { flex: 1; }
  input.bad { border-color: var(--fail); }
</style>
