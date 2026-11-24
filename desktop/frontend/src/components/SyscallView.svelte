<script lang="ts">
  import { eventKey } from '../lib/analysis'
  import { clock, frameName, frameWhere, num, rel, syscallArgs, syscallText } from '../lib/format'
  import { session } from '../lib/session.svelte'
  import type { SyscallEvent } from '../lib/types'
  import SyscallSummary from './SyscallSummary.svelte'

  const ROW = 24

  let view = $state<'summary' | 'events'>('events')
  let query = $state('')
  let names = $state<Set<string>>(new Set()) // empty: all
  let pidFilter = $state<number | null>(null)
  let follow = $state(true)
  let selected = $state<SyscallEvent | null>(null)

  let scroller = $state<HTMLDivElement>()
  let scrollTop = $state(0)
  let height = $state(400)

  const chips = $derived.by(() => {
    session.version
    return [...session.syscallCounts.entries()].sort((a, b) => b[1] - a[1])
  })

  // a new object per batch: the array itself is the same one, appended to
  const rows = $derived.by(() => {
    session.version
    const q = query.trim().toLowerCase()
    const all = session.syscalls
    if (!q && !names.size && pidFilter === null) return { list: all, n: all.length }
    const list = all.filter(
      (e) =>
        (!names.size || names.has(e.name)) &&
        (pidFilter === null || e.pid === pidFilter || e.tid === pidFilter) &&
        (!q || syscallText(e).includes(q)),
    )
    return { list, n: list.length }
  })

  const first = $derived(Math.max(0, Math.floor(scrollTop / ROW) - 10))
  const last = $derived(Math.min(rows.n, Math.ceil((scrollTop + height) / ROW) + 10))
  const visible = $derived(rows.list.slice(first, last))

  // keep the newest rows in view while following
  $effect(() => {
    rows.n
    if (follow && scroller) {
      queueMicrotask(() => {
        if (scroller) scroller.scrollTop = scroller.scrollHeight
      })
    }
  })

  function onScroll() {
    if (!scroller) return
    scrollTop = scroller.scrollTop
    const atBottom = scroller.scrollHeight - scroller.scrollTop - scroller.clientHeight < ROW * 2
    if (follow !== atBottom) follow = atBottom
  }

  // the stack taken on this very call (--stack-on), if any
  const hasStack = (e: SyscallEvent) => session.stackOf.has(eventKey(e.tid, e.ts))
  const selStack = $derived.by(() => {
    session.version
    return selected ? session.stackOf.get(eventKey(selected.tid, selected.ts)) ?? null : null
  })

  function toggle(n: string) {
    const s = new Set(names)
    if (s.has(n)) s.delete(n)
    else s.add(n)
    names = s
  }
</script>

<div class="wrap">
  <div class="tools">
    <div class="seg">
      <button class:on={view === 'events'} onclick={() => (view = 'events')}>Events</button>
      <button class:on={view === 'summary'} onclick={() => (view = 'summary')}>Summary</button>
    </div>
    {#if view === 'events'}
    <input type="search" placeholder="Filter: path, fd, name…" bind:value={query} />
    {#if pidFilter !== null}
      <button onclick={() => (pidFilter = null)}>PID {pidFilter} ✕</button>
    {/if}
    <label><input type="checkbox" bind:checked={follow} /> follow</label>
    <span class="muted small">{num(rows.n)} shown{session.syscallDropped ? `, oldest ${num(session.syscallDropped)} dropped` : ''}</span>
    {/if}
  </div>
  {#if view === 'summary'}
    <SyscallSummary />
  {:else}
  <div class="chips">
    {#each chips as [n, c] (n)}
      <button class="chip" class:on={names.has(n)} onclick={() => toggle(n)}>{n} <span>{num(c)}</span></button>
    {/each}
  </div>

  <div class="split">
    <div class="list" bind:this={scroller} bind:clientHeight={height} onscroll={onScroll}>
      <div class="head mono">
        <span class="c-t">time</span><span class="c-pid">pid</span><span class="c-tid">tid</span><span class="c-n">syscall</span><span>arguments</span>
      </div>
      {#if !rows.n}
        <div class="empty">
          {session.status === 'running' ? 'Waiting for system calls…' : 'No system call.'}
        </div>
      {/if}
      <div style="height: {rows.n * ROW}px; position: relative">
        {#each visible as e, i (first + i)}
          <div
            class="r mono"
            class:sel={selected === e}
            style="top: {(first + i) * ROW}px"
            onclick={() => { selected = e; follow = false }}
            role="row"
            tabindex="-1"
            onkeydown={() => {}}
          >
            <span class="c-t muted" title={clock(e.ts)}>{rel(e.ts, session.startedAt)}</span>
            <span class="c-pid"><button class="pid" onclick={(ev) => { ev.stopPropagation(); pidFilter = e.pid }}>{e.pid}</button></span>
            <span class="c-tid muted">{e.tid}</span>
            <span class="c-n">{e.name}{#if hasStack(e)}<span class="st" title="its stack was taken: select the row">⌥</span>{/if}</span>
            <span class="a">{syscallArgs(e)}</span>
          </div>
        {/each}
      </div>
    </div>

    {#if selected}
      <aside class="detail">
        <div class="dh"><b class="mono">{selected.name}</b><button class="x" onclick={() => (selected = null)}>✕</button></div>
        <p class="muted small">{clock(selected.ts)} · pid {selected.pid} · tid {selected.tid}</p>
        <table class="kv mono selectable">
          <tbody>
            {#each Object.entries(selected.args ?? {}) as [k, v]}
              <tr><td class="muted">{k}</td><td>{v === null ? '—' : String(v)}</td></tr>
            {/each}
          </tbody>
        </table>
        {#if selStack}
          <h3>called from</h3>
          <ol class="frames mono selectable">
            {#each (selStack.user ?? []).filter((f) => !/^0x0*$/.test(f.addr)) as f}
              <li class:unnamed={!f.sym} title={f.module ?? f.addr}>{frameName(f)}{#if frameWhere(f)}<span class="muted"> {frameWhere(f)}</span>{/if}</li>
            {/each}
          </ol>
        {/if}
        {#if selected.raw}
          <h3>raw registers</h3>
          <div class="mono small selectable">{selected.raw.join('  ')}</div>
        {/if}
      </aside>
    {/if}
  </div>
{/if}
</div>

<style>
  .wrap { display: flex; flex-direction: column; flex: 1; min-height: 0; }
  .tools { display: flex; gap: 10px; align-items: center; padding: 10px 14px 6px; }
  .tools input[type='search'] { width: 340px; }
  .seg { display: flex; }
  .seg button { border-radius: 0; }
  .seg button:first-child { border-radius: 6px 0 0 6px; }
  .seg button:last-child { border-radius: 0 6px 6px 0; border-left: none; }
  .seg button.on { background: var(--accent); border-color: var(--accent); color: var(--accent-text); }
  .small { font-size: 12px; }
  .chips { display: flex; flex-wrap: wrap; gap: 6px; padding: 0 14px 8px; }
  .chip { font-size: 12px; padding: 2px 8px; border-radius: 999px; font-family: var(--mono); }
  .chip span { color: var(--muted); margin-left: 4px; }
  .chip.on { background: var(--accent); color: var(--accent-text); border-color: var(--accent); }
  .chip.on span { color: inherit; }
  .split { flex: 1; display: flex; min-height: 0; border-top: 1px solid var(--border); }
  .list { flex: 1; overflow: auto; position: relative; background: var(--panel); }
  .head { position: sticky; top: 0; z-index: 1; display: flex; gap: 12px; padding: 4px 12px; background: var(--panel-2); border-bottom: 1px solid var(--border); color: var(--muted); font-size: 12px; }
  .r { position: absolute; left: 0; right: 0; height: 24px; display: flex; gap: 12px; align-items: center; padding: 0 12px; white-space: nowrap; cursor: default; }
  .r:hover { background: var(--row-hover); }
  .r.sel { background: var(--row-sel); }
  .c-t { width: 84px; flex: none; }
  .c-pid { width: 64px; flex: none; }
  .c-tid { width: 64px; flex: none; }
  .c-n { width: 104px; flex: none; font-weight: 600; overflow: hidden; text-overflow: ellipsis; }
  .a { overflow: hidden; text-overflow: ellipsis; }
  .st { color: var(--accent); margin-left: 4px; font-weight: 400; }
  .frames { margin: 4px 0 14px; padding: 0; list-style: none; font-size: 12px; }
  .frames li { padding: 1px 0 1px 8px; border-left: 2px solid var(--border); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .frames li:first-child { font-weight: 600; }
  .frames li.unnamed { color: var(--muted); }
  .pid { background: none; border: none; padding: 0; color: var(--accent); font: inherit; }
  .detail { width: 340px; flex: none; border-left: 1px solid var(--border); padding: 12px 14px; overflow: auto; background: var(--panel); }
  .dh { display: flex; justify-content: space-between; align-items: center; }
  .x { background: none; border: none; padding: 0 4px; }
  .kv { border-collapse: collapse; margin: 8px 0 14px; width: 100%; }
  .kv td { padding: 3px 8px 3px 0; vertical-align: top; word-break: break-all; }
</style>
