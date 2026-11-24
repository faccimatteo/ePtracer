<script lang="ts">
  import { num } from '../lib/format'
  import { session, type FuncStat, type StackStat } from '../lib/session.svelte'
  import FlameGraph from './FlameGraph.svelte'
  import OriginView from './OriginView.svelte'

  let side = $state<'user' | 'kernel'>('user')
  let chosen = $state<'flame' | 'functions' | 'events' | null>(null)
  // stacks on events only (no -s): straight to them
  const view = $derived(chosen ?? (!session.sampleTotal && session.originTotal ? 'events' : 'flame'))
  let sortBy = $state<'total' | 'self'>('total')
  let query = $state('')
  let fn = $state<string | null>(null)

  const data = $derived.by(() => {
    session.version
    const funcs = side === 'user' ? session.userFuncs : session.kernelFuncs
    const stacks = side === 'user' ? session.userStacks : session.kernelStacks
    let samples = 0
    for (const s of stacks.values()) samples += s.count
    const q = query.trim().toLowerCase()
    const list: FuncStat[] = [...funcs.values()]
      .filter((f) => !q || f.name.toLowerCase().includes(q))
      .sort((a, b) => b[sortBy] - a[sortBy] || b.total - a.total)
      .slice(0, 300)
      .map((f) => ({ ...f })) // fresh objects: rows redraw with the new counts
    const top: StackStat[] = [...stacks.values()]
      .filter((s) => !fn || s.frames.includes(fn))
      .sort((a, b) => b.count - a.count)
      .slice(0, 50)
      .map((s) => ({ ...s, pids: new Set(s.pids) }))
    return { samples, list, top, total: session.sampleTotal, events: session.originTotal }
  })

  const pct = (n: number) => (data.samples ? ((100 * n) / data.samples).toFixed(1) + '%' : '')
</script>

<div class="wrap">
  <div class="tools">
    {#if view !== 'events'}
    <div class="seg">
      <button class:on={side === 'user'} onclick={() => { side = 'user'; fn = null }}>User code</button>
      <button class:on={side === 'kernel'} onclick={() => { side = 'kernel'; fn = null }}>Kernel</button>
    </div>
    {/if}
    <div class="seg">
      <button class:on={view === 'flame'} onclick={() => (chosen = 'flame')} title="sampled: where the time goes">Flame graph</button>
      <button class:on={view === 'functions'} onclick={() => (chosen = 'functions')}>Functions</button>
      <button class:on={view === 'events'} onclick={() => (chosen = 'events')} title="taken at system calls and signals: which code did what">
        On events{#if data.events}&nbsp;<span class="cnt">{num(data.events)}</span>{/if}
      </button>
    </div>
    {#if view !== 'events'}
    <input type="search" placeholder="Find a function" bind:value={query} />
    <span class="muted small">
      {num(data.total)} samples, {num(data.samples)} with a {side} stack
    </span>
    {/if}
  </div>

  {#if view === 'events'}
    <OriginView />
  {:else if !data.samples}
    <div class="empty">
      {#if !data.total && data.events}
        No sampled stack: this session took stacks on events only (see On events).
      {:else if session.status === 'running'}
        Waiting for samples… A sample is taken while the target runs on a CPU: an idle process
        produces none.
      {:else}
        No {side} stack was sampled.
      {/if}
    </div>
  {:else if view === 'flame'}
    <FlameGraph
      stacks={side === 'user' ? session.userStacks : session.kernelStacks}
      version={session.version}
      {query}
    />
  {:else}
    <div class="split">
      <section class="funcs">
        <table class="grid">
          <thead>
            <tr>
              <th>Function</th>
              <th class="num"><button class="sort" class:on={sortBy === 'total'} onclick={() => (sortBy = 'total')} title="samples in which the function is on the stack">on stack</button></th>
              <th class="num"><button class="sort" class:on={sortBy === 'self'} onclick={() => (sortBy = 'self')} title="samples in which the function itself was running">running</button></th>
            </tr>
          </thead>
          <tbody>
            {#each data.list as f (f.name)}
              <tr class:sel={fn === f.name} onclick={() => (fn = fn === f.name ? null : f.name)}>
                <td class="mono name" title={f.name}>
                  <span class="bar" style="width: {(100 * f[sortBy]) / data.samples}%"></span>
                  {f.name}
                </td>
                <td class="num mono">{pct(f.total)}</td>
                <td class="num mono muted">{pct(f.self)}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </section>

      <section class="stacks">
        <h3>
          Most frequent stacks{#if fn}&nbsp;through <span class="mono">{fn}</span>
            <button class="clear" onclick={() => (fn = null)}>✕</button>{/if}
        </h3>
        {#each data.top as s (s.key)}
          <div class="stack">
            <div class="sh">
              <b>{pct(s.count)}</b>
              <span class="muted small">{num(s.count)} samples · pid {[...s.pids].slice(0, 4).join(', ')}{s.pids.size > 4 ? '…' : ''}</span>
            </div>
            <ol class="mono selectable">
              {#each [...s.frames].reverse() as f, i}
                <li class:hl={f === fn} class:leaf={i === s.frames.length - 1}>{f}</li>
              {/each}
            </ol>
          </div>
        {/each}
      </section>
    </div>
  {/if}
</div>

<style>
  .wrap { display: flex; flex-direction: column; flex: 1; min-height: 0; }
  .tools { display: flex; gap: 12px; align-items: center; padding: 10px 14px; }
  .tools input { width: 260px; }
  .small { font-size: 12px; }
  .seg { display: flex; }
  .seg button { border-radius: 0; }
  .seg button:first-child { border-radius: 6px 0 0 6px; }
  .seg button:last-child { border-radius: 0 6px 6px 0; border-left: none; }
  .cnt { opacity: 0.7; font-size: 11px; }
  .seg button.on { background: var(--accent); border-color: var(--accent); color: var(--accent-text); }
  .split { flex: 1; display: grid; grid-template-columns: minmax(380px, 1fr) minmax(380px, 1fr); min-height: 0; border-top: 1px solid var(--border); }
  .funcs { overflow: auto; background: var(--panel); border-right: 1px solid var(--border); }
  .funcs tr { cursor: pointer; }
  .name { position: relative; max-width: 420px; overflow: hidden; text-overflow: ellipsis; }
  .bar { position: absolute; left: 0; top: 2px; bottom: 2px; background: var(--accent); opacity: 0.14; border-radius: 2px; }
  .num { text-align: right; width: 90px; }
  .sort { background: none; border: none; padding: 0; color: var(--muted); font-size: 12px; font-weight: 600; }
  .sort.on { color: var(--text); text-decoration: underline; }
  .stacks { overflow: auto; padding: 12px 14px; }
  .clear { background: none; border: none; padding: 0 4px; }
  .stack { background: var(--panel); border: 1px solid var(--border); border-radius: 8px; padding: 8px 12px; margin-bottom: 10px; }
  .sh { display: flex; gap: 10px; align-items: baseline; margin-bottom: 4px; }
  ol { margin: 0; padding-left: 0; list-style: none; font-size: 12px; }
  li { padding: 1px 0 1px 10px; border-left: 2px solid var(--border); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  li.leaf { font-weight: 600; }
  li.hl { border-left-color: var(--accent); background: var(--row-sel); }
</style>
