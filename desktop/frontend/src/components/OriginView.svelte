<script lang="ts">
  // Stacks taken on events (--stack-on): which code made each system call or
  // raised each signal, grouped by code path.
  import { clock, frameName, num } from '../lib/format'
  import { session, type OriginStat } from '../lib/session.svelte'
  import Frames from './Frames.svelte'

  let label = $state<string | null>(null) // null: every event kind
  let query = $state('')
  let picked = $state<string | null>(null)
  let showKernel = $state(false)

  const data = $derived.by(() => {
    session.version
    const kinds = new Map<string, number>()
    for (const o of session.origins.values()) kinds.set(o.label, (kinds.get(o.label) ?? 0) + o.count)
    const q = query.trim().toLowerCase()
    const list: OriginStat[] = [...session.origins.values()]
      .filter((o) => (!label || o.label === label) && (!q || o.names.some((n) => n.toLowerCase().includes(q))))
      .sort((a, b) => b.count - a.count)
      .slice(0, 300)
      .map((o) => ({ ...o, pids: new Set(o.pids) }))
    return { kinds: [...kinds.entries()].sort((a, b) => b[1] - a[1]), list, total: session.originTotal }
  })

  const sel = $derived(data.list.find((o) => o.key === picked) ?? null)

  // the frame worth showing first: the innermost one outside libc's wrappers
  // (__openat, syscall, and the one named after the call itself: mprotect)
  function caller(o: OriginStat): string {
    return (
      o.names.find((n) => n !== o.label && !/^(__|_?syscall|syscall)/.test(n)) ??
      o.names.find((n) => n !== o.label) ??
      o.names[0] ??
      '?'
    )
  }

</script>

<div class="wrap">
  <div class="chips">
    <button class="chip" class:on={!label} onclick={() => (label = null)}>all <span>{num(data.total)}</span></button>
    {#each data.kinds as [k, c] (k)}
      <button class="chip" class:on={label === k} onclick={() => (label = label === k ? null : k)}>{k} <span>{num(c)}</span></button>
    {/each}
    <input type="search" placeholder="Find a function" bind:value={query} />
  </div>

  <div class="split">
    <section class="list">
      <table class="grid">
        <thead>
          <tr><th>event</th><th>from</th><th class="n">times</th><th class="n">last</th></tr>
        </thead>
        <tbody>
          {#each data.list as o (o.key)}
            <tr class:sel={picked === o.key} onclick={() => (picked = o.key)}>
              <td class="mono ev">{o.label}</td>
              <td class="mono from" title={o.names.join('\n')}>{caller(o)}</td>
              <td class="n mono">{num(o.count)}</td>
              <td class="n mono muted">{clock(o.last)}</td>
            </tr>
          {/each}
        </tbody>
      </table>
      {#if !data.list.length}
        <div class="empty">
          {session.status === 'running' ? 'Waiting for the first event…' : 'No stack was taken on an event.'}
        </div>
      {/if}
    </section>

    <aside class="detail">
      {#if sel}
        {@const ev = sel.sample}
        <div class="dh">
          <b class="mono">{sel.label}</b>
          <span class="muted small">{num(sel.count)}× · pid {[...sel.pids].slice(0, 4).join(', ')}{sel.pids.size > 4 ? '…' : ''}</span>
        </div>
        {#if ev.trigger?.kind === 'signal'}
          <p class="small muted">code {ev.trigger.code} · sent to {ev.trigger.to}</p>
        {/if}
        <h3>User stack <span class="muted small">(latest, innermost first)</span></h3>
        <Frames frames={ev.user ?? []} />
        {#if ev.kernel?.length}
          <button class="link" onclick={() => (showKernel = !showKernel)}>
            {showKernel ? 'Hide' : 'Show'} the kernel stack ({ev.kernel.length})
          </button>
          {#if showKernel}
            <ol class="frames mono selectable">
              {#each ev.kernel as f}<li>{frameName(f)}</li>{/each}
            </ol>
          {/if}
        {/if}
      {:else}
        <p class="muted small">
          Each row is an event and the code path it came from. Pick one to see the whole stack. For a frame
          without a symbol, <span class="mono">--stack-at</span> copies the option that takes a stack each time
          that code runs.
        </p>
      {/if}
    </aside>
  </div>
</div>

<style>
  .wrap { display: flex; flex-direction: column; flex: 1; min-height: 0; }
  .chips :global(.chip) { font-family: var(--mono); font-size: 11.5px; }
  .chips { display: flex; flex-wrap: wrap; gap: 6px; padding: 0 14px 8px; align-items: center; }
  .chips input { margin-left: auto; width: 220px; }
  .split { flex: 1; display: grid; grid-template-columns: minmax(360px, 1fr) minmax(360px, 1fr); min-height: 0; border-top: 1px solid var(--border); }
  .list { overflow: auto; background: var(--panel); border-right: 1px solid var(--border); }
  .list tr { cursor: pointer; }
  .ev { width: 120px; font-weight: 600; }
  .from { max-width: 380px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .n { text-align: right; width: 80px; }
  .detail { overflow: auto; padding: 12px 14px; }
  .dh { display: flex; gap: 10px; align-items: baseline; }
  .small { font-size: 12px; }
  h3 { font-size: 13px; margin: 12px 0 6px; }
  .frames { margin: 0 0 10px; padding: 0; list-style: none; font-size: 12px; }
  .frames li { padding: 1px 0 1px 10px; border-left: 2px solid var(--border); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .frames li:first-child { font-weight: 600; }
  .link { background: none; border: none; padding: 0; color: var(--accent); font-size: 12px; }
  .empty { padding: 20px; color: var(--muted); }
</style>
