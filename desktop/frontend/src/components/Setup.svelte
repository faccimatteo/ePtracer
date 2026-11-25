<script lang="ts">
  import { onMount } from 'svelte'
  import { backend } from '../lib/backend'
  import { DEFAULT_STACK_ON } from '../lib/format'
  import { session } from '../lib/session.svelte'
  import type { Preflight, Process } from '../lib/types'
  import RecordPanel from './RecordPanel.svelte'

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
  let http = $state(true)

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

  const machineOk = $derived(!!pf && pf.supported && pf.elevation.mode !== 'none')
  const what = $derived(syscalls || stacks || onEvents || http)
  const targetText = $derived(
    target === 'pid'
      ? picked
        ? `${picked.comm} · PID ${picked.pid}`
        : ''
      : program.trim()
        ? [program.trim().split('/').pop(), argLine.trim()].filter(Boolean).join(' ')
        : '',
  )
  const ready = $derived(machineOk && what && !!targetText)
  const blocker = $derived(
    !pf
      ? 'Checking this computer…'
      : !machineOk
        ? 'This computer cannot trace: see the checks.'
        : !targetText
          ? target === 'pid'
            ? 'Pick a process to trace.'
            : 'Name the program to start.'
          : !what
            ? 'Turn on at least one kind of recording.'
            : '',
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
      http,
    })
  }
</script>

<div class="page">
  <section class="main">
    <header>
      <div>
        <h1>Trace a process on this computer</h1>
        <p class="lede">
          {#if !pf}
            <span class="muted">Checking what this kernel supports…</span>
          {:else if pf.binaryErr}
            <span class="tag fail">Not ready</span> <span class="selectable">{pf.binaryErr}</span>
          {:else if pf.supported}
            <span class="tag ok">Ready</span>
            {#if pf.elevation.mode === 'pkexec'}
              Your password is asked when tracing starts.
              {#if pf.elevation.agentHint}<span class="warn">{pf.elevation.agentHint}</span>{/if}
            {/if}
          {:else}
            <span class="tag fail">Not supported</span> This kernel cannot run ePtracer.
          {/if}
          {#if pf?.items?.length}
            <button class="link" onclick={() => (showChecks = !showChecks)}>{showChecks ? 'Hide checks' : 'Show checks'}</button>
          {/if}
        </p>
      </div>
    </header>

    {#if pf?.elevation.mode === 'none'}
      <p class="banner fail">
        pkexec is not installed, so the app cannot get administrator rights. Install polkit, or run from a terminal:
        <code class="selectable">{pf.elevation.manual}</code>
      </p>
    {/if}
    {#if showChecks && pf?.items}
      <div class="checks">
        {#each pf.items as it}
          {@const viaPkexec = it.name === 'privileges' && pf.elevation.mode !== 'root'}
          <div class="check">
            <span class="tag {viaPkexec ? '' : it.status}">{viaPkexec ? 'at start' : it.status}</span>
            <b>{it.name}</b>
            <span class="muted selectable">{viaPkexec ? 'given by pkexec when tracing starts' : it.detail}</span>
          </div>
        {/each}
        {#if !pf.complete}
          <p class="muted small">The BPF programs are only loaded with administrator rights: the session is the last check.</p>
        {/if}
      </div>
    {/if}

    <div class="toolbar">
      <div class="seg">
        <button class:on={target === 'pid'} onclick={() => (target = 'pid')}>Running process</button>
        <button class:on={target === 'program'} onclick={() => (target = 'program')}>Start a program</button>
      </div>
      {#if target === 'pid'}
        <input type="search" placeholder="Search by name, command line or PID" bind:value={query} />
        <label class="check-inline"><input type="checkbox" class="switch" bind:checked={onlyMine} /> Only mine</label>
        <button class="ghost" onclick={refresh} title="Read the process list again">Refresh</button>
      {/if}
    </div>

    {#if target === 'pid'}
      {#if procErr}<p class="banner fail">{procErr}</p>{/if}
      <div class="list">
        <table class="grid">
          <thead><tr><th class="pid">PID</th><th>Name</th><th>User</th><th>Command line</th></tr></thead>
          <tbody>
            {#each shown as p (p.pid)}
              <tr class:sel={picked?.pid === p.pid} onclick={() => (picked = p)} ondblclick={() => { picked = p; if (ready) start() }}>
                <td class="mono muted pid">{p.pid}</td>
                <td class="name">{p.comm}</td>
                <td class="muted">{p.user}</td>
                <td class="mono muted cmd" title={p.cmdline}>{p.cmdline}</td>
              </tr>
            {/each}
          </tbody>
        </table>
        {#if !shown.length}<div class="empty">No process matches “{query}”.</div>{/if}
      </div>
    {:else}
      <div class="prog">
        <label for="prog">Program</label>
        <div class="row">
          <input id="prog" type="text" class="mono" placeholder="/usr/bin/curl, or a name in PATH" bind:value={program} />
          <button onclick={browse}>Browse…</button>
        </div>
        <label for="args">Arguments</label>
        <input id="args" type="text" class="mono" placeholder="-s https://example.com" bind:value={argLine} />
        <p class="muted small">
          The program runs as you, not as administrator, and is traced from its first instruction. Arguments cannot
          contain spaces yet.
        </p>
      </div>
    {/if}
  </section>

  <RecordPanel
    {targetText}
    targetHint={target === 'pid' ? 'running process' : 'started by ePtracer'}
    {ready}
    {blocker}
    onstart={start}
  >
    <label class="opt">
      <input type="checkbox" class="switch" bind:checked={syscalls} />
      <span><b>System calls</b><small>Files opened, memory mapped, processes started, privileges changed</small></span>
    </label>
    <label class="opt">
      <input type="checkbox" class="switch" bind:checked={http} />
      <span><b>HTTP traffic</b><small>Requests and responses, TLS included, read inside the process: no proxy, no certificate</small></span>
    </label>
    <label class="opt">
      <input type="checkbox" class="switch" bind:checked={stacks} />
      <span><b>Where time goes</b><small>Sampled stack traces of user and kernel code, as a flame graph</small></span>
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
    <label class="opt">
      <input type="checkbox" class="switch" bind:checked={followForks} />
      <span><b>Child processes</b><small>Also trace what the target starts</small></span>
    </label>
  </RecordPanel>
</div>

<style>
  .page { display: grid; grid-template-columns: minmax(0, 1fr) 340px; flex: 1; min-height: 0; }
  .main { display: flex; flex-direction: column; gap: 14px; padding: 22px 24px 18px; min-width: 0; min-height: 0; }
  .lede { margin: 6px 0 0; color: var(--ink-2); display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  .banner { margin: 0; padding: 8px 12px; border-radius: var(--radius); background: var(--fail-soft); }
  .checks { display: flex; flex-direction: column; gap: 6px; padding: 12px 14px; background: var(--surface); border: 1px solid var(--line); border-radius: var(--radius); }
  .check { display: grid; grid-template-columns: 64px 110px minmax(0, 1fr); gap: 10px; align-items: baseline; font-size: var(--t-sm); }
  .check .tag { justify-self: start; }
  .toolbar { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
  .toolbar input[type='search'] { flex: 1; min-width: 200px; }
  .check-inline { display: flex; align-items: center; gap: 7px; color: var(--ink-2); cursor: pointer; }
  .list { flex: 1; min-height: 160px; overflow: auto; background: var(--surface); border: 1px solid var(--line); border-radius: var(--radius); }
  .list tr { cursor: pointer; }
  .pid { width: 80px; }
  .name { font-weight: 540; }
  .cmd { max-width: 520px; overflow: hidden; text-overflow: ellipsis; }
  .prog { display: flex; flex-direction: column; gap: 6px; max-width: 720px; }
  .prog label { font-size: var(--t-sm); font-weight: 560; color: var(--ink-2); margin-top: 6px; }
  .prog .row { display: flex; gap: 8px; }
  .prog .row input { flex: 1; }
  .opt { display: flex; gap: 12px; align-items: flex-start; padding: 11px 0; border-bottom: 1px solid var(--line); cursor: pointer; }
  .opt:last-child { border-bottom: none; }
  .opt > span { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
  .opt b { font-weight: 580; }
  .opt small { color: var(--ink-3); font-size: var(--t-sm); line-height: 1.4; }
  .events { margin-top: 6px; width: 100%; font-size: 11.5px; }
</style>
