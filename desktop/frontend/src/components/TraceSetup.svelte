<script lang="ts">
  // The second step of the launcher: what to record about the target picked.
  // Four presets named by purpose; "Customize" opens the flags they set.
  import { onMount, untrack } from 'svelte'
  import { backend } from '../lib/backend'
  import { DEFAULT_STACK_ON } from '../lib/format'
  import { loadRecord, remember, saveRecord, type Choice, type Record } from '../lib/launch'
  import { session } from '../lib/session.svelte'
  import Info from './Info.svelte'
  import AppIcon from './AppIcon.svelte'
  import { appIcon, fileIcon } from '../lib/icons.svelte'

  let {
    choice: initial,
    where,
    blocker: targetBlocker,
    onback,
  }: {
    choice: Choice
    /** "this computer", "Pixel 7a · Android 14" */
    where: string
    /** why the machine or device cannot trace, '' when it can */
    blocker: string
    onback: () => void
  } = $props()

  // a copy: the program and its arguments are typed here
  let choice = $state<Choice>({ ...initial })
  const android = $derived(choice.kind === 'app')

  const defaults = (a: boolean): Record => ({
    syscalls: !a,
    onEvents: !a,
    stackOn: DEFAULT_STACK_ON,
    http: true,
    stacks: false,
    followForks: true,
    intercept: false,
    proxy: '127.0.0.1:8080',
    serverProxy: '',
  })
  // the record of the kind picked, once: a later change of target remounts this
  const first = untrack(() => choice.kind === 'app')
  let r = $state<Record>(loadRecord(first, defaults(first)))
  let custom = $state(false)
  let starting = $state(false)

  // body: one line on the card; about: the "i" next to the title
  type Preset = { id: string; title: string; body: string; about: string; on: () => boolean; set: (v: boolean) => void; android?: boolean }
  const presets: Preset[] = [
    {
      id: 'behaviour',
      title: 'Behaviour',
      body: 'Files, processes, memory, privileges',
      about: 'System calls with their arguments: files opened, programs run, memory made executable, privileges changed. With the stack of the code behind the ones that matter most.',
      on: () => r.syscalls || r.onEvents,
      set: (v) => ((r.syscalls = v), (r.onEvents = v)),
    },
    {
      id: 'network',
      title: 'Network',
      body: 'HTTP and HTTPS, read in the process',
      about: 'Requests and responses read inside the process, TLS included. No proxy and no certificate to install.',
      on: () => r.http,
      set: (v) => (r.http = v),
    },
    {
      id: 'proxy',
      title: 'Through your proxy',
      body: 'Burp or any proxy, pinning intact',
      about: 'Your proxy shows, holds and edits every request. TLS is spliced: the app keeps its own connection to the real server, so certificate pinning still holds.',
      on: () => r.intercept,
      set: (v) => (r.intercept = v),
      android: true,
    },
    {
      id: 'performance',
      title: 'Performance',
      body: 'Sampled stacks, flame graph',
      about: 'Where time goes: the stacks of user and kernel code, sampled about a thousand times a second, as a flame graph.',
      on: () => r.stacks,
      set: (v) => (r.stacks = v),
    },
  ]
  const shown = $derived(presets.filter((p) => !p.android || android))

  const hostPort = /^(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+):[0-9]{1,5}$/
  const proxyOk = $derived(!android || !r.intercept || hostPort.test(r.proxy.trim()))
  const serverProxyOk = $derived(!android || !r.intercept || !r.serverProxy.trim() || hostPort.test(r.serverProxy.trim()))
  const isLocal = (ep: string) => /^(127\.|localhost:|\[::1\])/.test(ep.trim())
  const anything = $derived(r.syscalls || r.onEvents || r.http || r.stacks || (android && r.intercept))

  // -I: the proxy hands every request back to ePtracer through its upstream
  // proxy, so that has to be set in the proxy before the session starts, or
  // nothing reaches the servers. The address is worked out here, before.
  const UPSTREAM_KEY = 'eptracer.upstream-set'
  let upstream = $state('')
  let upstreamSet = $state(false)
  let copied = $state(false)
  const needUpstream = $derived(android && r.intercept && proxyOk && serverProxyOk)
  const androidOptions = (upstreamPort: number) => ({
    serial: choice.kind === 'app' ? choice.serial : '',
    package: choice.kind === 'app' ? choice.pkg.name : '',
    syscalls: r.syscalls,
    stacks: r.stacks,
    stackOn: r.onEvents ? r.stackOn.trim() : '',
    http: r.http,
    intercept: r.intercept,
    proxy: r.proxy.trim(),
    serverProxy: r.intercept ? r.serverProxy.trim() : '',
    upstreamPort,
  })
  $effect(() => {
    if (!needUpstream) return
    // only the proxy addresses matter: a new one asks again
    const proxy = r.proxy.trim()
    const serverProxy = r.serverProxy.trim()
    const o = untrack(() => ({ ...androidOptions(0), proxy, serverProxy }))
    let live = true
    const t = setTimeout(async () => {
      try {
        const u = await backend.androidUpstream(o)
        if (!live || u === upstream) return
        upstream = u
        let prev = ''
        try {
          prev = localStorage.getItem(UPSTREAM_KEY) ?? ''
        } catch {}
        // set once in the proxy, it stays there: the same address is not asked again
        upstreamSet = !!u && prev === u
      } catch {
        if (live) upstream = ''
      }
    }, 250)
    return () => {
      live = false
      clearTimeout(t)
    }
  })
  const upstreamPort = $derived(Number(/:(\d+)$/.exec(upstream)?.[1] ?? 0))
  async function copyUpstream() {
    await backend.copy(upstream)
    copied = true
    setTimeout(() => (copied = false), 1200)
  }

  const blocker = $derived(
    targetBlocker ||
      (choice.kind === 'program' && !choice.program.trim()
        ? 'Name the program to start.'
        : !anything
          ? 'Pick at least one thing to record.'
          : !proxyOk || !serverProxyOk
            ? 'The proxy must be HOST:PORT.'
            : needUpstream && !upstream
              ? 'Finding a free port for the upstream…'
              : needUpstream && !upstreamSet
                ? 'Set the upstream in your proxy.'
                : ''),
  )

  const title = $derived(
    choice.kind === 'proc'
      ? choice.proc.comm
      : choice.kind === 'program'
        ? choice.program.trim().split('/').pop() || 'A program'
        : choice.pkg.name,
  )
  const sub = $derived(
    choice.kind === 'proc'
      ? `PID ${choice.proc.pid} · ${choice.proc.user}`
      : choice.kind === 'program'
        ? 'Started by ePtracer'
        : choice.pkg.running
          ? 'Running'
          : 'Starts with tracing',
  )

  async function browse() {
    if (choice.kind !== 'program') return
    const p = await backend.pickProgram()
    if (p) choice = { ...choice, program: p }
  }

  async function start() {
    if (blocker || starting) return
    starting = true
    saveRecord(android, $state.snapshot(r))
    remember(choice)
    const stackOn = r.onEvents ? r.stackOn.trim() : ''
    try {
      if (choice.kind === 'app') {
        if (needUpstream)
          try {
            localStorage.setItem(UPSTREAM_KEY, upstream)
          } catch {}
        await session.beginAndroid(androidOptions(needUpstream ? upstreamPort : 0), choice.model || choice.serial)
      } else {
        await session.begin({
          target: choice.kind === 'proc' ? 'pid' : 'program',
          pid: choice.kind === 'proc' ? choice.proc.pid : 0,
          program: choice.kind === 'program' ? choice.program.trim() : '',
          args: choice.kind === 'program' ? choice.args.split(/\s+/).filter(Boolean) : [],
          syscalls: r.syscalls,
          stacks: r.stacks,
          followForks: r.followForks,
          stackOn,
          http: r.http,
        })
      }
    } finally {
      starting = false
    }
  }

  function onkey(e: KeyboardEvent) {
    const t = e.target as HTMLElement
    const typing = t.tagName === 'INPUT' && (t as HTMLInputElement).type === 'text'
    if (e.key === 'Escape') {
      e.preventDefault()
      onback()
    } else if (e.key === 'Enter' && (!typing || e.metaKey || e.ctrlKey) && t.tagName !== 'BUTTON') {
      e.preventDefault()
      start()
    }
  }

  // focus the step, not the Start button: the Enter that picked the target
  // must not also start it
  let root: HTMLDivElement | undefined = $state()
  let progInput: HTMLInputElement | undefined = $state()
  onMount(() => (choice.kind === 'program' && !choice.program ? progInput : root)?.focus())
</script>

<svelte:window onkeydown={onkey} />

<div class="setup" bind:this={root} tabindex="-1">
  <button class="back ghost" onclick={onback}>
    <svg viewBox="0 0 16 16" aria-hidden="true"><path d="M10 3.5 5.5 8l4.5 4.5" /></svg>
    All targets
    <kbd>Esc</kbd>
  </button>

  <header class="target">
    <AppIcon
      size={48}
      name={title}
      src={choice.kind === 'app' ? appIcon(choice.serial, choice.pkg.name) : choice.kind === 'proc' ? fileIcon(choice.proc.icon) : ''}
      fallback={choice.kind === 'app' ? 'letter' : 'program'}
    />
    <div class="who">
      <h1 class="selectable" class:mono-title={android}>{title}</h1>
      <p>{sub} <span class="dot">·</span> <span class="where">{where}</span></p>
    </div>
  </header>

  {#if choice.kind === 'program'}
    <div class="prog">
      <label for="prog">Program</label>
      <div class="row">
        <input id="prog" bind:this={progInput} type="text" class="mono" placeholder="/usr/bin/curl, or a name in PATH" bind:value={choice.program} />
        <button onclick={browse}>Browse…</button>
      </div>
      <label for="args">Arguments</label>
      <input id="args" type="text" class="mono" placeholder="-s https://example.com" bind:value={choice.args} />
      <small>Runs as you, from its first instruction. No spaces in arguments yet.</small>
    </div>
  {/if}

  <section>
    <h2>What to record</h2>
    <div class="presets">
      {#each shown as p (p.id)}
        {@const on = p.on()}
        <div
          class="preset"
          class:on
          role="button"
          tabindex="0"
          aria-pressed={on}
          onclick={() => p.set(!on)}
          onkeydown={(e) => {
            if (e.key === ' ' || (e.key === 'Enter' && e.target === e.currentTarget)) {
              e.preventDefault()
              e.stopPropagation()
              p.set(!on)
            }
          }}
        >
          <span class="check" aria-hidden="true">
            <svg viewBox="0 0 16 16"><path d="m4 8.5 2.5 2.5L12 5.5" /></svg>
          </span>
          <b>{p.title} <Info label="About {p.title}">{p.about}</Info></b>
          <small>{p.body}</small>
        </div>
      {/each}
    </div>

    {#if android && r.intercept}
      <div class="proxyrow">
        <div class="field">
          <label for="proxy">
            Proxy
            <Info label="About the proxy address">
              {isLocal(r.proxy)
                ? 'A proxy on this computer, reached by the device over USB or adb: no shared Wi-Fi, no firewall rule.'
                : 'A proxy on another machine, as the device reaches it over the network. For one on this computer, 127.0.0.1:PORT is simpler.'}
            </Info>
          </label>
          <input id="proxy" type="text" class="mono" class:bad={!proxyOk} bind:value={r.proxy} placeholder="127.0.0.1:8080" />
        </div>
        {#if needUpstream}
          <div class="field">
            <span class="lbl">
              Its upstream proxy
              <Info label="About the upstream proxy">
                Set it in your proxy before starting, for every host (<code>*</code>): it is how the requests, as your
                proxy lets them through, reach the servers. Burp: <b>Settings → Network → Connections → Upstream proxy
                servers</b>. Caido, mitmproxy, ZAP: their upstream or chained proxy. Set once, it stays: the address does
                not change between sessions.
              </Info>
            </span>
            <div class="up" class:done={upstreamSet}>
              <code class="selectable">{upstream || '…'}</code>
              <button class="ghost tiny" onclick={copyUpstream} disabled={!upstream}>{copied ? 'Copied' : 'Copy'}</button>
              <label class="set">
                <input type="checkbox" bind:checked={upstreamSet} disabled={!upstream} />
                Set
              </label>
            </div>
          </div>
        {/if}
      </div>
    {/if}

    <button class="link more" onclick={() => (custom = !custom)} aria-expanded={custom}>
      {custom ? 'Hide details' : 'Customize'}
    </button>
    {#if custom}
      <div class="custom">
        <label class="opt">
          <input type="checkbox" class="switch" bind:checked={r.syscalls} />
          <span><b>System calls</b><small>With their arguments</small></span>
        </label>
        <label class="opt">
          <input type="checkbox" class="switch" bind:checked={r.onEvents} />
          <span>
            <b>Stacks at these events</b>
            <small>System call names, <code>signals</code> for faults</small>
            {#if r.onEvents}
              <input class="mono events" type="text" bind:value={r.stackOn} aria-label="Events to take the stack at" />
            {/if}
          </span>
        </label>
        {#if !android}
          <label class="opt">
            <input type="checkbox" class="switch" bind:checked={r.followForks} />
            <span><b>Child processes</b><small>Also what it starts</small></span>
          </label>
        {/if}
        {#if android && r.intercept}
          <div class="opt field">
            <label for="sproxy">
              Server proxy, optional
              <Info label="About the server proxy">
                For servers only a proxy can reach, such as a test environment behind a VPN. It must pass TLS through
                untouched.
              </Info>
            </label>
            <input id="sproxy" type="text" class="mono" class:bad={!serverProxyOk} bind:value={r.serverProxy} placeholder="127.0.0.1:8090" />
          </div>
        {/if}
      </div>
    {/if}
  </section>

  <footer>
    {#if session.error}<p class="err selectable">{session.error}</p>{/if}
    <div class="go">
      <span class="why">{blocker}</span>
      <button class="primary start" disabled={!!blocker || starting} onclick={start}>
        Start tracing <kbd>↵</kbd>
      </button>
    </div>
  </footer>
</div>

<style>
  .setup:focus { outline: none; }
  .setup { width: min(720px, 100%); margin: 0 auto; display: flex; flex-direction: column; gap: 26px; padding: 28px 24px 40px; }
  .back { align-self: flex-start; display: inline-flex; align-items: center; gap: 6px; margin-left: -10px; color: var(--ink-2); }
  .back svg { width: 14px; height: 14px; fill: none; stroke: currentColor; stroke-width: 1.6; stroke-linecap: round; stroke-linejoin: round; }
  kbd { font: 500 10.5px var(--mono); color: var(--ink-3); border: 1px solid var(--line); border-radius: 5px; padding: 1px 5px; }
  .target { display: flex; align-items: center; gap: 16px; }
  .who { min-width: 0; }
  .who h1 { font-size: 28px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .who h1.mono-title { font-size: 22px; letter-spacing: -0.02em; }
  .who p { margin: 4px 0 0; color: var(--ink-2); }
  .dot, .where { color: var(--ink-3); }
  h2 { margin-bottom: 12px; }
  .presets { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 10px; }
  .preset {
    position: relative;
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: 6px;
    text-align: left;
    padding: 16px 16px 16px;
    border-radius: var(--radius);
    background: var(--surface);
    border: 1px solid var(--line);
    font-weight: 400;
  }
  .preset { cursor: pointer; }
  .preset:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
  .preset b { display: inline-flex; align-items: center; gap: 4px; }
  .preset:hover { background: var(--surface-2); border-color: var(--line-strong); }
  .preset b { font-size: var(--t-lg); font-weight: 600; letter-spacing: -0.015em; }
  .preset small { color: var(--ink-2); font-size: var(--t-sm); line-height: 1.45; padding-right: 18px; }
  .preset.on { border-color: var(--accent); background: var(--accent-soft); box-shadow: inset 0 0 0 1px var(--accent); }
  .check { position: absolute; top: 14px; right: 14px; width: 18px; height: 18px; border-radius: 50%; border: 1px solid var(--line-strong); display: grid; place-items: center; }
  .check svg { width: 12px; height: 12px; fill: none; stroke: transparent; stroke-width: 2; stroke-linecap: round; stroke-linejoin: round; }
  .preset.on .check { background: var(--accent); border-color: var(--accent); }
  .preset.on .check svg { stroke: var(--accent-ink); }
  .more { margin-top: 14px; font-size: var(--t-sm); }
  .custom { margin-top: 8px; padding: 4px 16px; border: 1px solid var(--line); border-radius: var(--radius); background: var(--surface); }
  .opt { display: flex; gap: 12px; align-items: flex-start; padding: 12px 0; border-bottom: 1px solid var(--line); cursor: pointer; }
  .opt:last-child { border-bottom: none; }
  .opt > span { display: flex; flex-direction: column; gap: 2px; min-width: 0; flex: 1; }
  .opt b { font-weight: 560; }
  .opt small, .prog small { color: var(--ink-3); font-size: var(--t-sm); line-height: 1.4; }
  .events { margin-top: 6px; width: 100%; font-size: 11.5px; }
  .field { display: flex; flex-direction: column; gap: 5px; margin-top: 14px; cursor: default; }
  .field label, .prog label { font-size: var(--t-sm); font-weight: 500; color: var(--ink-2); }
  .prog { display: flex; flex-direction: column; gap: 6px; }
  .prog .row { display: flex; gap: 8px; }
  .prog .row input { flex: 1; }
  .prog label + input, .prog .row + label { margin-top: 4px; }
  footer { display: flex; flex-direction: column; gap: 10px; padding-top: 18px; border-top: 1px solid var(--line); }
  .go { display: flex; align-items: center; justify-content: flex-end; gap: 16px; }
  .why { color: var(--ink-3); font-size: var(--t-sm); }
  .start { display: inline-flex; align-items: center; gap: 10px; padding: 10px 22px; font-size: 14px; }
  .start kbd { color: inherit; opacity: 0.55; border-color: currentColor; }
  .proxyrow { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; margin-top: 14px; }
  .proxyrow .field { margin-top: 0; }
  .lbl, .field label { display: inline-flex; align-items: center; gap: 4px; font-size: var(--t-sm); font-weight: 500; color: var(--ink-2); }
  .up { display: flex; align-items: center; gap: 6px; height: 36px; padding: 0 6px 0 12px; border-radius: var(--radius-sm); border: 1px solid var(--accent); background: var(--accent-soft); }
  .up.done { border-color: var(--line); background: var(--surface); }
  .up code { flex: 1; font-family: var(--mono); font-size: 12.5px; color: var(--ink); }
  .tiny { padding: 3px 8px; font-size: var(--t-sm); }
  .set { display: inline-flex; align-items: center; gap: 5px; font-size: var(--t-sm); font-weight: 500; color: var(--ink); cursor: pointer; padding-right: 4px; }
  .err { margin: 0; font-size: var(--t-sm); color: var(--fail); max-height: 120px; overflow: auto; }
</style>
