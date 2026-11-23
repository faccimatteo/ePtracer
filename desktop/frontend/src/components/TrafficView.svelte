<script lang="ts">
  import { clock, num } from '../lib/format'
  import { session, type TrafficKind } from '../lib/session.svelte'

  let query = $state('')
  let only = $state<TrafficKind | null>(null)
  let follow = $state(true)
  let list = $state<HTMLDivElement>()

  const data = $derived.by(() => {
    session.version
    const q = query.trim().toLowerCase()
    const rows = session.traffic.filter(
      (r) => (!only || r.kind === only) && (!q || r.text.toLowerCase().includes(q)),
    )
    return { rows, stats: { ...session.trafficStats } }
  })

  $effect(() => {
    data.rows.length
    if (follow && list) queueMicrotask(() => list && (list.scrollTop = list.scrollHeight))
  })

  const labels: [TrafficKind, string][] = [
    ['connection', 'connections'],
    ['request', 'requests to the proxy'],
    ['delivered', 'answers delivered'],
    ['dropped', 'dropped or refused'],
    ['problem', 'problems'],
  ]
  const statOf = (k: TrafficKind) =>
    ({ connection: data.stats.connections, request: data.stats.requests, delivered: data.stats.delivered,
       dropped: data.stats.dropped, problem: data.stats.problems, info: 0 })[k]
</script>

<div class="wrap">
  <div class="tools">
    {#each labels as [k, l]}
      <button class="stat {k}" class:on={only === k} onclick={() => (only = only === k ? null : k)}>
        <b>{num(statOf(k))}</b> {l}
      </button>
    {/each}
    <input type="search" placeholder="Filter: host, path…" bind:value={query} />
    <label><input type="checkbox" bind:checked={follow} /> follow</label>
  </div>
  <div class="list mono selectable" bind:this={list}>
    {#each data.rows as r (r.seq)}
      <div class="r {r.kind}">
        <span class="muted t">{clock(r.ts)}</span>
        <span class="k">{r.kind === 'connection' ? 'conn' : r.kind === 'request' ? 'req' : r.kind === 'delivered' ? 'ok' : r.kind === 'dropped' ? 'drop' : r.kind === 'problem' ? '!' : ''}</span>
        <span class="x">{r.text}</span>
      </div>
    {/each}
    {#if !data.rows.length}
      <div class="empty">
        {session.status === 'running'
          ? 'Waiting for the app to connect… Use the app: its connections and requests appear here, and the requests in your proxy.'
          : 'No traffic.'}
      </div>
    {/if}
  </div>
</div>

<style>
  .wrap { display: flex; flex-direction: column; flex: 1; min-height: 0; }
  .tools { display: flex; gap: 8px; align-items: center; padding: 10px 14px; flex-wrap: wrap; }
  .tools input[type='search'] { width: 240px; margin-left: auto; }
  .stat { font-size: 12.5px; padding: 3px 10px; border-radius: 999px; }
  .stat.on { border-color: var(--accent); background: var(--row-sel); }
  .stat.delivered b { color: var(--ok); }
  .stat.dropped b { color: var(--warn); }
  .stat.problem b { color: var(--fail); }
  .list { flex: 1; overflow: auto; background: var(--panel); border-top: 1px solid var(--border); padding: 4px 0; }
  .r { display: flex; gap: 10px; padding: 2px 14px; white-space: nowrap; }
  .r:hover { background: var(--row-hover); }
  .t { flex: none; }
  .k { width: 34px; flex: none; font-size: 11px; color: var(--muted); padding-top: 1px; }
  .x { overflow: hidden; text-overflow: ellipsis; }
  .r.delivered .k { color: var(--ok); }
  .r.dropped .k, .r.dropped .x { color: var(--warn); }
  .r.problem .k, .r.problem .x { color: var(--fail); }
  .r.connection .x { font-weight: 600; }
</style>
