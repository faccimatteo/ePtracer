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

  // what each line says happened, in words
  const labels: [TrafficKind, string, string][] = [
    ['connection', 'connections', 'Connections the app opened, taken through the proxy'],
    ['request', 'sent to the proxy', 'Requests handed to your proxy'],
    ['delivered', 'reached the server', 'Requests the proxy let through, delivered to the server'],
    ['retried', 'sent again by the app', 'The app gave up on a dead connection and sent the same request on a new one: it did reach the server'],
    ['dropped', 'not delivered', 'Requests that never reached the server: the app gave up on them, or the proxy dropped them'],
    ['problem', 'problems', 'Errors: the proxy or a server could not be reached'],
  ]
  const badge: Record<TrafficKind, string> = {
    connection: 'Connection',
    request: 'To proxy',
    delivered: 'Delivered',
    retried: 'Retried',
    dropped: 'Not delivered',
    problem: 'Problem',
    info: '',
  }
  const statOf = (k: TrafficKind) =>
    ({ connection: data.stats.connections, request: data.stats.requests, delivered: data.stats.delivered,
       retried: data.stats.retried, dropped: data.stats.dropped, problem: data.stats.problems, info: 0 })[k]
</script>

<div class="wrap">
  <div class="tools">
    {#each labels as [k, l, help]}
      {#if k !== 'retried' || statOf(k)}
        <button class="chip stat {k}" class:on={only === k} title={help} onclick={() => (only = only === k ? null : k)}>
          <b>{num(statOf(k))}</b> {l}
        </button>
      {/if}
    {/each}
    <input type="search" placeholder="Filter: host, path…" bind:value={query} />
    <label class="follow"><input type="checkbox" class="switch" bind:checked={follow} /> Follow</label>
  </div>
  <div class="list mono selectable" bind:this={list}>
    {#each data.rows as r (r.seq)}
      <div class="r {r.kind}">
        <span class="muted t">{clock(r.ts)}</span>
        <span class="k">{#if badge[r.kind]}<span class="tag {r.kind}">{badge[r.kind]}</span>{/if}</span>
        <span class="x">{r.text}</span>
      </div>
    {/each}
    {#if !data.rows.length}
      <div class="empty">
        {session.status === 'running'
          ? 'Waiting for the app to connect. Use the app: each connection and request appears here as it goes through your proxy.'
          : 'No traffic.'}
      </div>
    {/if}
  </div>
</div>

<style>
  .wrap { display: flex; flex-direction: column; flex: 1; min-height: 0; }
  .tools { display: flex; gap: 8px; align-items: center; padding: 10px 14px; flex-wrap: wrap; }
  .tools input[type='search'] { width: 240px; margin-left: auto; }
  .stat b { font-variant-numeric: tabular-nums; }
  .stat.delivered b, .stat.retried b { color: var(--ok); }
  .stat.dropped b { color: var(--warn); }
  .stat.problem b { color: var(--fail); }
  .stat.on b { color: inherit; }
  .follow { display: flex; gap: 7px; align-items: center; color: var(--ink-2); cursor: pointer; font-family: var(--sans); }
  .list { flex: 1; overflow: auto; background: var(--panel); border-top: 1px solid var(--border); padding: 4px 0; }
  .r { display: flex; gap: 10px; padding: 2px 14px; white-space: nowrap; }
  .r:hover { background: var(--row-hover); }
  .t { flex: none; }
  .k { width: 96px; flex: none; }
  .k .tag { font-family: var(--sans); }
  .tag.connection { background: var(--info-soft); color: var(--info); }
  .tag.request { background: var(--sunken); color: var(--ink-2); }
  .tag.delivered, .tag.retried { background: var(--ok-soft); color: var(--ok); }
  .tag.dropped { background: var(--warn-soft); color: var(--warn); }
  .tag.problem { background: var(--fail-soft); color: var(--fail); }
  .x { overflow: hidden; text-overflow: ellipsis; }
  .r.dropped .x { color: var(--warn); }
  .r.problem .x { color: var(--fail); }
  .r.connection .x { font-weight: 600; }
</style>
