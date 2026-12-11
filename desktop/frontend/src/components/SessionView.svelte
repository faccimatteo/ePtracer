<script lang="ts">
  import { backend } from '../lib/backend'
  import { num } from '../lib/format'
  import { session } from '../lib/session.svelte'
  import SyscallView from './SyscallView.svelte'
  import StackView from './StackView.svelte'
  import ProcessView from './ProcessView.svelte'
  import LogView from './LogView.svelte'
  import TrafficView from './TrafficView.svelte'
  import HttpView from './HttpView.svelte'

  type Tab = 'http' | 'traffic' | 'syscalls' | 'stacks' | 'processes' | 'log'
  // the tabs this session has; a recording only knows once it is loaded
  const tabs = $derived.by(() => {
    const m = session.meta
    const t: Tab[] = []
    if (m?.http) t.push('http')
    if (m?.intercept) t.push('traffic')
    if (m?.syscalls) t.push('syscalls')
    if (m?.stacks) t.push('stacks')
    return [...t, 'processes', 'log'] as Tab[]
  })
  let picked = $state<Tab | null>(null)
  const tab = $derived<Tab>(picked && tabs.includes(picked) ? picked : tabs[0])

  const counts = $derived.by(() => {
    session.version
    return {
      syscalls: session.syscalls.length + session.syscallDropped,
      stacks: session.stackTotal,
      processes: session.procs.size,
      log: session.logs.length,
      traffic: session.trafficStats.requests,
      http: session.httpList.length,
      total: session.total,
    }
  })

  const targetLabel = $derived(session.meta?.label ?? '')

  const endText = $derived.by(() => {
    const e = session.end
    if (!e) return ''
    switch (e.reason) {
      case 'stopped':
        return 'Tracing stopped.'
      case 'auth_dismissed':
        return 'The administrator password was not given: nothing was traced.'
      case 'not_authorized':
        return 'This user is not allowed to run ePtracer as administrator.'
      case 'recording': {
        const r = session.recordingInfo
        return r
          ? `Recording ${r.path}: ${r.events.toLocaleString()} events${r.skipped ? `, ${r.skipped} lines that are not events skipped` : ''}.`
          : 'Recording loaded.'
      }
      case 'start_failed':
        return session.meta?.kind === 'android'
          ? 'ePtracer could not start on the device.'
          : 'ePtracer could not start tracing.'
      case 'exited':
        switch (e.stopReason) {
          case 'nothing_to_trace':
            return 'The target is gone: nothing left to trace.'
          case 'error':
            return 'ePtracer stopped on an error.'
          default:
            return `ePtracer stopped (${e.stopReason ?? 'exit code ' + e.exitCode}).`
        }
    }
  })
  const endBad = $derived(
    !!session.end &&
      session.end.reason !== 'stopped' &&
      session.end.reason !== 'recording' &&
      session.end.stopReason !== 'nothing_to_trace',
  )
  const lastError = $derived.by(() => {
    session.version
    for (let i = session.logs.length - 1; i >= 0; i--)
      if (session.logs[i].level === 'error') return session.logs[i].msg
    return ''
  })

  let saved = $state('')
  async function save() {
    try {
      const p = await backend.saveRecording(session.suggestedName())
      if (p) saved = p
    } catch (e) {
      saved = 'not saved: ' + String(e)
    }
  }

  // -I: an alert while the proxy refuses connections, shown for a while after
  // each failure, and a word when it answers again
  const ALERT_MS = 12_000
  let now = $state(Date.now())
  $effect(() => {
    const t = setInterval(() => (now = Date.now()), 1000)
    return () => clearInterval(t)
  })
  const proxy = $derived.by(() => {
    session.version
    return { ...session.proxy }
  })
  const live = $derived(session.status === 'running' && session.meta?.kind !== 'recording')
  const proxyDown = $derived(live && proxy.status === 'down' && now - proxy.failSeen < ALERT_MS)
  const proxyBack = $derived(live && proxy.status === 'ok' && proxy.recovered > 0 && now - proxy.recoveredSeen < 6000)
  let dismissedAt = $state(0) // the failure the user closed the alert on
  const showDown = $derived(proxyDown && dismissedAt !== proxy.failures && !proxy.notStarted)

  // what each tab shows, for whoever opens it for the first time
  const about: Record<Tab, string> = {
    http: 'Every request the app sent and the response it got, read inside the app (TLS included). Pick one for its headers and body.',
    traffic: 'What happened to each connection and request on its way through your proxy, step by step: handed to the proxy, then delivered to the server or not.',
    syscalls: 'The system calls the target made: files opened, memory mapped, processes started, network.',
    stacks: 'Where the target spends its time (sampled stacks), and which code triggered each recorded event.',
    processes: 'The processes of the target: started, replaced by another program, ended.',
    log: "ePtracer's own messages: what it set up, and anything that went wrong.",
  }

  let copied = $state(false)
  async function copyCommand() {
    await backend.copy(session.command.join(' '))
    copied = true
    setTimeout(() => (copied = false), 1200)
  }
</script>

<div class="view">
  <div class="bar">
    <div class="who">
      <span class="pill {session.status}">
        {#if session.status === 'authorizing'}Waiting for password
        {:else if session.status === 'starting'}Starting on the device
        {:else if session.status === 'loading'}Opening
        {:else if session.meta?.kind === 'recording'}Recording
        {:else if session.status === 'running'}<span class="dot"></span>Tracing
        {:else if session.status === 'stopping'}Stopping
        {:else}Ended{/if}
      </span>
      <span class="target selectable" title={targetLabel}>{targetLabel}</span>
      <span class="muted small tnum">{num(counts.total)} events</span>
      {#if session.meta?.intercept && proxy.addr}
        <span
          class="proxy {proxy.notStarted ? 'down' : proxy.status}"
          title={proxy.notStarted
            ? 'Interception could not be started: requests do not go through the proxy'
            : proxy.status === 'down'
            ? `The proxy at ${proxy.addr} cannot be reached: requests do not go through it`
            : proxy.status === 'ok'
              ? `Requests go through the proxy at ${proxy.addr}`
              : `No request has gone through the proxy at ${proxy.addr} yet`}
        >
          <span class="pdot"></span>Proxy {proxy.addr}
          <span class="pstate">{proxy.notStarted ? 'not in use' : proxy.status === 'down' ? 'unreachable' : proxy.status === 'ok' ? 'connected' : 'waiting'}</span>
        </span>
      {/if}
    </div>
    <div class="actions">
      {#if saved}<span class="muted small saved selectable" title={saved}>{saved.startsWith('not saved') ? saved : 'Saved to ' + saved}</span>{/if}
      {#if session.command.length}
        <button class="ghost" onclick={copyCommand} title={session.command.join(' ')}>{copied ? 'Copied' : 'Copy command'}</button>
      {/if}
      {#if session.status === 'ended' && session.meta?.kind !== 'recording' && session.total > 0}
        <button onclick={save} title="All the events of this session, as NDJSON, to open again later">Save recording…</button>
      {/if}
      {#if session.status === 'ended'}
        <button class="primary" onclick={() => session.close()}>{session.meta?.kind === 'recording' ? 'Close' : 'New session'}</button>
      {:else if session.status !== 'loading'}
        <button class="danger" disabled={session.status === 'stopping'} onclick={() => session.stop()}>Stop</button>
      {/if}
    </div>
  </div>

  {#if session.status === 'authorizing'}
    <div class="notice">Confirm with your password in the system dialog to start tracing.</div>
  {/if}
  {#if session.meta?.intercept && proxy.notStarted}
    <div class="alert" role="alert">
      <svg viewBox="0 0 16 16" aria-hidden="true"><path d="M8 1.5 15 14H1L8 1.5Z" /><path d="M8 6v3.5M8 11.6v.1" /></svg>
      <div class="atext">
        <b>Interception is not active: your proxy sees nothing</b>
        <span>
          ePtracer could not set it up, so the app talks to the servers directly for this whole session. The rest
          (system calls, stacks, HTTP read inside the app) is still recorded. Fix the cause and start a new session.
        </span>
        {#if proxy.reasons.length}
          <pre class="selectable">{proxy.reasons.join('\n')}</pre>
        {/if}
      </div>
    </div>
  {/if}
  {#if showDown}
    <div class="alert" role="alert">
      <svg viewBox="0 0 16 16" aria-hidden="true"><path d="M8 1.5 15 14H1L8 1.5Z" /><path d="M8 6v3.5M8 11.6v.1" /></svg>
      <div class="atext">
        <b>Your proxy cannot be reached: requests are not going through it</b>
        <span>
          ePtracer could not connect to <code class="selectable">{proxy.addr}</code> from the device, so the app's
          requests are stopped and fail instead of reaching the servers. Check that the proxy is running and listens
          on that address and port (on all interfaces, not only 127.0.0.1), and that the device can reach it.
        </span>
        <span class="muted small">{num(proxy.failures)} {proxy.failures === 1 ? 'connection' : 'connections'} refused so far</span>
      </div>
      <button class="ghost small-btn" onclick={() => (dismissedAt = proxy.failures)} title="Hide until the next failure">Hide</button>
    </div>
  {:else if proxyBack}
    <div class="alert ok" role="status">
      <b>The proxy answers again</b> <span>Requests go through {proxy.addr} from now on.</span>
    </div>
  {/if}
  {#if session.plan?.upstream && !session.upstreamSetBefore && session.status !== 'ended' && !proxy.notStarted}
    <div class="notice upstream">
      One step in your proxy: set its <b>upstream proxy</b>, for every host (<code>*</code>), to
      <code class="selectable">{session.plan.upstream}</code>
      <button class="ghost small-btn" onclick={() => backend.copy(session.plan?.upstream ?? '')}>copy</button>
      <span class="muted">It is in the proxy's network or connection settings. Without it, the proxy answers the app itself and the requests never reach the servers.</span>
    </div>
  {/if}
  {#if session.end}
    <div class="notice" class:bad={endBad}>
      {endText}
      {#if endBad && (lastError || session.end.message || session.end.stderr)}
        <pre class="selectable">{lastError || session.end.message}{session.end.stderr ? '\n' + session.end.stderr : ''}</pre>
      {/if}
    </div>
  {/if}

  <div class="tabs">
    {#if session.meta?.http}
      <button class:active={tab === 'http'} onclick={() => (picked = 'http')} title={about.http}>HTTP<span class="count">{num(counts.http)}</span></button>
    {/if}
    {#if session.meta?.intercept}
      <button class:active={tab === 'traffic'} onclick={() => (picked = 'traffic')} title={about.traffic}>Proxy<span class="count">{num(counts.traffic)}</span></button>
    {/if}
    {#if session.meta?.syscalls}
      <button class:active={tab === 'syscalls'} onclick={() => (picked = 'syscalls')}>System calls<span class="count">{num(counts.syscalls)}</span></button>
    {/if}
    {#if session.meta?.stacks}
      <button class:active={tab === 'stacks'} onclick={() => (picked = 'stacks')}>Stack traces<span class="count">{num(counts.stacks)}</span></button>
    {/if}
    <button class:active={tab === 'processes'} onclick={() => (picked = 'processes')}>Processes<span class="count">{counts.processes}</span></button>
    <button class:active={tab === 'log'} onclick={() => (picked = 'log')}>Log<span class="count">{counts.log}</span></button>
  </div>

  <p class="about">{about[tab]}</p>

  <div class="body">
    {#if tab === 'http'}<HttpView />
    {:else if tab === 'traffic'}<TrafficView />
    {:else if tab === 'syscalls'}<SyscallView />
    {:else if tab === 'stacks'}<StackView />
    {:else if tab === 'processes'}<ProcessView />
    {:else}<LogView />{/if}
  </div>
</div>

<style>
  .view { display: flex; flex-direction: column; flex: 1; min-height: 0; }
  .bar { display: flex; align-items: center; justify-content: space-between; gap: 16px; padding: 12px 18px; background: var(--surface); }
  .who { display: flex; align-items: center; gap: 12px; min-width: 0; }
  .actions { display: flex; align-items: center; gap: 8px; flex: none; }
  .target { font-weight: 620; font-size: 14px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .pill { display: inline-flex; align-items: center; gap: 6px; font-size: var(--t-xs); font-weight: 650; text-transform: uppercase; letter-spacing: 0.05em; padding: 3px 9px; border-radius: 999px; background: var(--sunken); color: var(--ink-2); white-space: nowrap; }
  .pill.running { background: var(--ok-soft); color: var(--live); }
  .pill.authorizing, .pill.starting, .pill.loading, .pill.stopping { background: var(--warn-soft); color: var(--warn); }
  .dot { width: 6px; height: 6px; border-radius: 50%; background: currentColor; animation: pulse 1.6s ease-in-out infinite; }
  @keyframes pulse { 50% { opacity: 0.3; } }
  .saved { max-width: 260px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .notice { padding: 9px 18px; background: var(--surface-2); border-top: 1px solid var(--line); font-size: var(--t-md); color: var(--ink-2); }
  .notice.bad { background: var(--fail-soft); color: var(--fail); }
  .notice.upstream { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; background: var(--info-soft); color: var(--ink); }
  .notice.upstream .muted { flex-basis: 100%; font-size: var(--t-sm); }
  .small-btn { padding: 1px 8px; font-size: var(--t-sm); }
  .notice pre { margin: 6px 0 0; font-family: var(--mono); font-size: 12px; white-space: pre-wrap; color: var(--ink); max-height: 140px; overflow: auto; }
  .tabs { padding: 0 14px; background: var(--surface); }
  .about { margin: 0; padding: 8px 18px; font-size: var(--t-sm); color: var(--ink-3); background: var(--surface); border-bottom: 1px solid var(--line); }
  .proxy { display: inline-flex; align-items: center; gap: 6px; font-size: var(--t-sm); padding: 2px 9px; border-radius: 999px; background: var(--sunken); color: var(--ink-2); white-space: nowrap; font-family: var(--mono); font-size: 11.5px; }
  .pstate { font-family: var(--sans); font-weight: 600; }
  .pdot { width: 7px; height: 7px; border-radius: 50%; background: var(--ink-3); }
  .proxy.ok { background: var(--ok-soft); color: var(--ok); }
  .proxy.ok .pdot { background: var(--ok); }
  .proxy.down { background: var(--fail-soft); color: var(--fail); }
  .proxy.down .pdot { background: var(--fail); animation: pulse 1.2s ease-in-out infinite; }
  .alert { display: flex; gap: 12px; align-items: flex-start; padding: 12px 18px; background: var(--fail-soft); color: var(--fail); border-top: 1px solid color-mix(in srgb, var(--fail) 30%, transparent); border-bottom: 1px solid color-mix(in srgb, var(--fail) 30%, transparent); }
  .alert svg { width: 18px; height: 18px; flex: none; margin-top: 1px; fill: none; stroke: currentColor; stroke-width: 1.5; stroke-linejoin: round; stroke-linecap: round; }
  .atext { display: flex; flex-direction: column; gap: 3px; flex: 1; min-width: 0; }
  .atext b { font-size: var(--t-lg); }
  .atext span { color: var(--ink); }
  .atext span.muted { color: var(--ink-3); }
  .atext pre { margin: 4px 0 0; padding: 8px 10px; border-radius: var(--radius-sm); background: var(--sunken); color: var(--ink); font-family: var(--mono); font-size: var(--t-sm); white-space: pre-wrap; overflow-wrap: anywhere; }
  .alert.ok { background: var(--ok-soft); color: var(--ok); padding: 9px 18px; align-items: baseline; gap: 8px; }
  .alert.ok span { color: var(--ink); }
  .body { flex: 1; min-height: 0; display: flex; flex-direction: column; }
</style>
