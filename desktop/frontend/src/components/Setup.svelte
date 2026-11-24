<script lang="ts">
  import { onMount } from 'svelte'
  import { backend } from '../lib/backend'
  import { DEFAULT_STACK_ON } from '../lib/format'
  import { session } from '../lib/session.svelte'
  import type { Preflight, Process } from '../lib/types'

  let pf = $state<Preflight | null>(null)
  let showChecks = $state(false)

  let target = $state<'pid' | 'program'>('pid')
  let procs = $state<Process[]>([])
  let procErr = $state('')
  let query = $state('')
  let onlyMine = $state(true)
  let picked = $state<Process | null>(null)

  let program = $state('')
  let argLine = $state('')

  let syscalls = $state(true)
  let stacks = $state(true)
  let followForks = $state(true)
  let onEvents = $state(true)
  let stackOn = $state(DEFAULT_STACK_ON)

  onMount(() => {
    backend.preflight().then((p) => {
      pf = p
      showChecks = !p.supported
    })
    refresh()
  })

  async function refresh() {
    try {
      procs = await backend.processes()
      procErr = ''
      if (picked && !procs.some((p) => p.pid === picked!.pid)) picked = null
    } catch (e) {
      procErr = String(e)
    }
  }

  const shown = $derived.by(() => {
    const q = query.trim().toLowerCase()
    return procs
      .filter((p) => !onlyMine || p.mine)
      .filter(
        (p) =>
          !q ||
          String(p.pid) === q ||
          p.comm.toLowerCase().includes(q) ||
          p.cmdline.toLowerCase().includes(q),
      )
      .slice(0, 500)
  })

  async function browse() {
    const p = await backend.pickProgram()
    if (p) program = p
  }

  const ready = $derived(
    !!pf &&
      pf.supported &&
      pf.elevation.mode !== 'none' &&
      (syscalls || stacks || onEvents) &&
      (target === 'pid' ? !!picked : program.trim() !== ''),
  )

  function start() {
    session.begin({
      target,
      pid: picked?.pid ?? 0,
      program: program.trim(),
      args: argLine.split(/\s+/).filter(Boolean),
      syscalls,
      stacks,
      followForks,
      stackOn: onEvents ? stackOn.trim() : '',
    })
  }
</script>

<div class="setup">
  <!-- 1. can this machine trace? -->
  <section class="card">
    <div class="row">
      <h2>1 · This computer</h2>
      {#if !pf}
        <span class="muted">checking…</span>
      {:else if pf.binaryErr}
        <span class="fail">✕ {pf.binaryErr}</span>
      {:else if pf.supported}
        <span class="ok">✓ ready to trace</span>
      {:else}
        <span class="fail">✕ this kernel cannot run ePtracer</span>
      {/if}
      {#if pf?.items?.length}
        <button class="link" onclick={() => (showChecks = !showChecks)}>
          {showChecks ? 'hide details' : 'details'}
        </button>
      {/if}
    </div>
    {#if pf}
      {#if pf.elevation.mode === 'pkexec'}
        <p class="muted small">
          Tracing needs administrator rights: your password is asked when tracing starts.
          {#if pf.elevation.agentHint}<span class="warn">({pf.elevation.agentHint})</span>{/if}
        </p>
      {:else if pf.elevation.mode === 'none'}
        <p class="fail small">
          pkexec is not installed, so the app cannot get administrator rights. Install polkit, or run
          from a terminal: <code class="selectable">{pf.elevation.manual}</code>
        </p>
      {/if}
      {#if showChecks && pf.items}
        <table class="checks">
          <tbody>
            {#each pf.items as it}
              {@const viaPkexec = it.name === 'privileges' && pf.elevation.mode !== 'root'}
              <tr>
                <td class={viaPkexec ? 'muted' : it.status}>{viaPkexec ? '→' : it.status === 'ok' ? '✓' : it.status === 'warn' ? '!' : '✕'}</td>
                <td>{it.name}</td>
                <td class="muted selectable">
                  {viaPkexec ? 'provided by pkexec when tracing starts' : it.detail}
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
        {#if !pf.complete}
          <p class="muted small">BPF programs are only test-loaded with administrator rights: the session is the final check.</p>
        {/if}
      {/if}
    {/if}
  </section>

  <!-- 2. what to trace -->
  <section class="card grow">
    <div class="row">
      <h2>2 · Target</h2>
      <div class="seg">
        <button class:on={target === 'pid'} onclick={() => (target = 'pid')}>A running process</button>
        <button class:on={target === 'program'} onclick={() => (target = 'program')}>Start a program</button>
      </div>
    </div>

    {#if target === 'pid'}
      <div class="row">
        <input type="search" placeholder="Search by name, command line or PID" bind:value={query} />
        <label><input type="checkbox" bind:checked={onlyMine} /> only mine</label>
        <button onclick={refresh}>Refresh</button>
      </div>
      {#if procErr}<p class="fail">{procErr}</p>{/if}
      <div class="plist">
        <table class="grid">
          <thead><tr><th>PID</th><th>Name</th><th>User</th><th>Command line</th></tr></thead>
          <tbody>
            {#each shown as p (p.pid)}
              <tr class:sel={picked?.pid === p.pid} onclick={() => (picked = p)} ondblclick={() => { picked = p; if (ready) start() }}>
                <td class="mono">{p.pid}</td>
                <td>{p.comm}</td>
                <td class="muted">{p.user}</td>
                <td class="mono muted cmd" title={p.cmdline}>{p.cmdline}</td>
              </tr>
            {/each}
          </tbody>
        </table>
        {#if !shown.length}<div class="empty">No process matches.</div>{/if}
      </div>
    {:else}
      <div class="prog">
        <label for="prog">Program</label>
        <div class="row">
          <input id="prog" type="text" class="mono wide" placeholder="/usr/bin/curl or a name in PATH" bind:value={program} />
          <button onclick={browse}>Browse…</button>
        </div>
        <label for="args">Arguments</label>
        <input id="args" type="text" class="mono wide" placeholder="-s https://example.com" bind:value={argLine} />
        <p class="muted small">
          The program runs as you, not as administrator, and is traced from its first instruction.
          Arguments cannot contain spaces yet.
        </p>
      </div>
    {/if}
  </section>

  <!-- 3. what to see -->
  <section class="card">
    <h2>3 · What to see</h2>
    <div class="modes">
      <label class="mode">
        <input type="checkbox" bind:checked={syscalls} />
        <div><b>System calls</b><span class="muted">files opened, memory mapped, processes started, privileges changed…</span></div>
      </label>
      <label class="mode">
        <input type="checkbox" bind:checked={stacks} />
        <div><b>Stack traces</b><span class="muted">sampled call stacks: where the program spends its time, in user and kernel code</span></div>
      </label>
      <label class="mode">
        <input type="checkbox" bind:checked={onEvents} />
        <div>
          <b>Who did it</b>
          <span class="muted">the stack at each file open, program run, memory made executable, ptrace, connection and crash: which code did what</span>
          {#if onEvents}
            <input class="mono events" type="text" bind:value={stackOn} title="system calls by name, and 'signals' for the fault signals" />
          {/if}
        </div>
      </label>
      <label class="mode">
        <input type="checkbox" bind:checked={followForks} />
        <div><b>Include child processes</b><span class="muted">also trace what the target starts</span></div>
      </label>
    </div>
    <div class="row end">
      {#if session.error}<span class="fail selectable">{session.error}</span>{/if}
      <button class="primary" disabled={!ready} onclick={start}>Start tracing</button>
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
  }
  .grow { display: flex; flex-direction: column; min-height: 0; }
  .row { display: flex; align-items: center; gap: 12px; margin-bottom: 10px; flex-wrap: wrap; }
  .row h2 { margin: 0; }
  .row.end { justify-content: flex-end; margin: 14px 0 0; }
  .row input[type='search'] { flex: 1; min-width: 200px; }
  .small { font-size: 12.5px; margin: 6px 0 0; }
  button.link { background: none; border: none; color: var(--accent); padding: 0; }
  .checks { margin-top: 10px; border-collapse: collapse; font-size: 13px; }
  .checks td { padding: 2px 12px 2px 0; }
  .seg { display: flex; margin-left: auto; }
  .seg button { border-radius: 0; }
  .seg button:first-child { border-radius: 6px 0 0 6px; }
  .seg button:last-child { border-radius: 0 6px 6px 0; border-left: none; }
  .seg button.on { background: var(--accent); border-color: var(--accent); color: var(--accent-text); }
  .plist { flex: 1; overflow: auto; border: 1px solid var(--border); border-radius: 8px; min-height: 160px; }
  .plist tr { cursor: pointer; }
  .cmd { max-width: 560px; overflow: hidden; text-overflow: ellipsis; }
  .prog { display: flex; flex-direction: column; gap: 6px; max-width: 760px; }
  .prog label { font-size: 12px; color: var(--muted); }
  .prog .row { margin: 0; }
  .wide { flex: 1; width: 100%; }
  .modes { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 10px; }
  .mode { display: flex; gap: 10px; align-items: flex-start; padding: 10px; border: 1px solid var(--border); border-radius: 8px; cursor: pointer; }
  .mode div { display: flex; flex-direction: column; }
  .mode span { font-size: 12.5px; }
</style>
