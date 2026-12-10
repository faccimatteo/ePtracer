<script lang="ts">
  // -H: every request the target made and the answer it got, read inside the
  // process (TLS included).
  import { backend } from '../lib/backend'
  import { clock, num } from '../lib/format'
  import {
    bodyView,
    bytesLabel,
    curlOf,
    header,
    isPlumbing,
    requestOrigin,
    requestStackKey,
    statusClass,
    type HttpExchange,
    type RequestOrigin,
  } from '../lib/http'
  import { session } from '../lib/session.svelte'
  import type { HttpMessageEvent, StackEvent } from '../lib/types'
  import Frames from './Frames.svelte'

  type StatusFilter = 'all' | 'ok' | 'info' | 'warn' | 'fail' | 'pending'
  let query = $state('')
  let status = $state<StatusFilter>('all')
  let pickedId = $state<number | null>(null)
  let side = $state<'request' | 'response'>('request')
  let follow = $state(true)
  let copied = $state('')
  let showStack = $state(false)
  let list: HTMLDivElement | undefined = $state()

  const data = $derived.by(() => {
    session.version
    const q = query.trim().toLowerCase()
    const counts: Record<StatusFilter, number> = { all: 0, ok: 0, info: 0, warn: 0, fail: 0, pending: 0 }
    const rows: (HttpExchange & { origin: RequestOrigin | null })[] = []
    for (const x of session.httpList) {
      const c = statusClass(x.res?.status) as StatusFilter
      // a fresh object, so the row redraws when a response or a stack arrives
      const row = { ...x, origin: requestOrigin(stackOf(x)) }
      if (q && !`${x.method} ${x.host}${x.path} ${x.comm} ${row.origin?.name ?? ''} ${x.res?.status ?? ''}`.toLowerCase().includes(q)) continue
      counts.all++
      counts[c]++
      if (status === 'all' || status === c) rows.push(row)
    }
    return { rows: rows.slice(-3000), counts }
  })

  const sel = $derived.by(() => {
    session.version
    return pickedId == null ? null : (session.http.get(pickedId) ?? null)
  })
  // the stack taken when the request was sent (--stack-on http)
  function stackOf(x: HttpExchange): StackEvent | undefined {
    const k = requestStackKey(x.req)
    return k ? session.httpStacks.get(k) : undefined
  }
  const selStack = $derived.by(() => {
    session.version
    return sel ? stackOf(sel) : undefined
  })
  const selOrigin = $derived<RequestOrigin | null>(requestOrigin(selStack))
  const fromTitle = (o: RequestOrigin | null, x: HttpExchange) =>
    (o ? `sent from ${o.name}${o.file && o.file !== o.name ? ' in ' + o.file : ''} · ` : '') + `thread ${x.comm} · PID ${x.pid}`
  const msg = $derived<HttpMessageEvent | undefined>(side === 'request' ? sel?.req : sel?.res)
  const body = $derived(bodyView(msg))

  $effect(() => {
    data.rows.length
    if (follow && list) queueMicrotask(() => list && (list.scrollTop = list.scrollHeight))
  })

  function pick(x: HttpExchange) {
    pickedId = x.id
    follow = false
    if (!x.req) side = 'response'
  }

  async function copy(what: string, text: string) {
    await backend.copy(text)
    copied = what
    setTimeout(() => (copied = ''), 1200)
  }

  const chips: [StatusFilter, string][] = [
    ['all', 'All'],
    ['ok', '2xx'],
    ['info', '3xx'],
    ['warn', '4xx'],
    ['fail', '5xx'],
    ['pending', 'No answer'],
  ]
  const size = (m?: HttpMessageEvent) => (m ? bytesLabel(m.body_len ?? 0) : '')
</script>

<div class="wrap">
  <div class="tools">
    <div class="chips">
      {#each chips as [k, label] (k)}
        <button class="chip" class:on={status === k} onclick={() => (status = k)}>{label}<span>{num(data.counts[k])}</span></button>
      {/each}
    </div>
    <input type="search" placeholder="Filter: host, path, method, status, sending code" bind:value={query} />
    <label class="follow"><input type="checkbox" class="switch" bind:checked={follow} /> Follow</label>
  </div>

  <div class="split">
    <div class="list" bind:this={list} onwheel={() => (follow = false)}>
      <table class="grid">
        <thead>
          <tr><th class="t">Time</th><th class="m">Method</th><th>Host and path</th><th class="s">Status</th><th class="n">Size</th><th class="p">From</th></tr>
        </thead>
        <tbody>
          {#each data.rows as x (x.id)}
            <tr class:sel={pickedId === x.id} onclick={() => pick(x)}>
              <td class="mono muted t">{clock(x.ts)}</td>
              <td class="m"><span class="method {x.method.toLowerCase()}">{x.method || '—'}</span></td>
              <td class="url mono" title={x.host + x.path}>
                {#if x.tls}<span class="lock" title="TLS, read inside the process">TLS</span>{/if}<span class="host">{x.host}</span><span class="path">{x.path}</span>
              </td>
              <td class="s">
                {#if x.res?.status}<span class="tag {statusClass(x.res.status)}">{x.res.status}</span>{:else}<span class="muted">…</span>{/if}
              </td>
              <td class="n mono muted">{size(x.res)}</td>
              <td class="p" title={fromTitle(x.origin, x)}>
                {#if x.origin}<span class="mono org">{x.origin.name}</span>{:else}<span class="muted">{x.comm}</span>{/if}
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
      {#if !data.rows.length}
        <div class="empty">
          {#if session.httpList.length}
            No request matches the filter.
          {:else if session.status === 'running'}
            Waiting for the first request. HTTP is read when the target sends or receives it: use the app or program now.
          {:else}
            No HTTP request was seen.
          {/if}
        </div>
      {/if}
    </div>

    <section class="detail">
      {#if sel}
        <div class="dh">
          <div class="line">
            <span class="method {sel.method.toLowerCase()}">{sel.method || 'response'}</span>
            <span class="mono selectable full">{sel.host}{sel.path}</span>
          </div>
          <div class="meta muted small">
            {#if sel.res?.status}<span class="tag {statusClass(sel.res.status)}">{sel.res.status} {sel.res.reason ?? ''}</span>{/if}
            <span>{sel.proto.toUpperCase()}</span>
            <span>{sel.tls ? 'TLS, read in the process' : 'cleartext'}</span>
            <span>{sel.comm} · PID {sel.pid}</span>
            {#if sel.req?.peer}<span class="mono">{sel.req.peer.ip.replace(/^::ffff:/, '')}:{sel.req.peer.port}</span>{/if}
            {#if sel.req && sel.res}<span>{Math.max(0, (sel.res.ts - sel.req.ts) / 1e6).toFixed(0)} ms</span>{/if}
          </div>
          <div class="actions">
            <div class="seg">
              <button class:on={side === 'request'} disabled={!sel.req} onclick={() => (side = 'request')}>Request</button>
              <button class:on={side === 'response'} disabled={!sel.res} onclick={() => (side = 'response')}>Response</button>
            </div>
            {#if sel.req}
              <button class="ghost" onclick={() => copy('curl', curlOf(sel))}>{copied === 'curl' ? 'Copied' : 'Copy as curl'}</button>
            {/if}
            {#if body.kind === 'text' || body.kind === 'json'}
              <button class="ghost" onclick={() => copy('body', body.text)}>{copied === 'body' ? 'Copied' : 'Copy body'}</button>
            {/if}
          </div>
        </div>

        {#if sel.req?.stack_ts}
          <div class="sent">
            <span class="label">Sent from</span>
            {#if selStack}
              {#if selOrigin}
                <span class="mono selectable org">{selOrigin.name}</span>
                {#if selOrigin.file && selOrigin.file !== selOrigin.name}<span class="muted small">in {selOrigin.file}</span>{/if}
              {:else}
                <span class="muted small">only TLS and runtime code on the stack</span>
              {/if}
              <button class="link" onclick={() => (showStack = !showStack)}>
                {showStack ? 'Hide' : 'Show'} the stack ({selStack.user?.length ?? 0})
              </button>
            {:else}
              <span class="muted small">the stack has not arrived yet</span>
            {/if}
          </div>
          {#if showStack && selStack}
            <Frames frames={selStack.user ?? []} mark={selOrigin?.index ?? -1} dim={isPlumbing} />
          {/if}
        {/if}

        {#if msg}
          <h3>Headers <span class="cnt">{msg.headers?.length ?? 0}</span></h3>
          <table class="headers selectable">
            <tbody>
              {#each msg.headers ?? [] as [k, v], i (i)}
                <tr><th class="mono">{k}</th><td class="mono">{v}</td></tr>
              {/each}
            </tbody>
          </table>

          <h3>
            Body
            <span class="cnt">{bytesLabel(msg.body_len ?? 0)}</span>
            {#if header(msg, 'content-type')}<span class="ct mono">{header(msg, 'content-type')}</span>{/if}
            {#if msg.decoded && msg.body_len}<span class="tag info">decompressed</span>{/if}
            {#if msg.truncated}<span class="tag warn">cut</span>{/if}
            {#if msg.complete === false}<span class="tag warn">incomplete</span>{/if}
          </h3>
          {#if body.kind === 'empty'}
            <p class="muted small">No body.</p>
          {:else if body.kind === 'binary'}
            <pre class="body hex selectable">{body.hex}</pre>
          {:else}
            <pre class="body selectable">{body.text}</pre>
          {/if}
        {:else}
          <p class="muted small">{side === 'response' ? 'No response yet.' : 'The request was not seen, only its response.'}</p>
        {/if}
      {:else}
        <div class="hint">
          <b>Pick a request</b>
          <p class="muted">Headers and bodies come decoded and decompressed, as the target sent and received them. Copy as curl replays one.</p>
        </div>
      {/if}
    </section>
  </div>
</div>

<style>
  .wrap { display: flex; flex-direction: column; flex: 1; min-height: 0; }
  .tools { display: flex; align-items: center; gap: 12px; padding: 10px 16px; flex-wrap: wrap; }
  .chips { display: flex; gap: 6px; flex-wrap: wrap; }
  .tools input[type='search'] { flex: 1; min-width: 220px; }
  .follow { display: flex; gap: 7px; align-items: center; color: var(--ink-2); cursor: pointer; }
  .split { flex: 1; display: grid; grid-template-columns: minmax(420px, 1.25fr) minmax(360px, 1fr); min-height: 0; border-top: 1px solid var(--line); }
  .list { overflow: auto; background: var(--surface); border-right: 1px solid var(--line); }
  .list tr { cursor: pointer; }
  .t { width: 96px; }
  .m { width: 74px; }
  .s { width: 70px; }
  .n { width: 70px; text-align: right; }
  .p { width: 170px; max-width: 170px; overflow: hidden; text-overflow: ellipsis; }
  .org { font-size: 11.5px; color: var(--ink); }
  .sent { display: flex; flex-wrap: wrap; gap: 4px 8px; align-items: baseline; padding: 10px 0 8px; border-bottom: 1px solid var(--line); margin-bottom: 4px; }
  .sent .label { font-size: var(--t-xs); font-weight: 600; text-transform: uppercase; letter-spacing: 0.06em; color: var(--ink-3); }
  .sent .org { font-weight: 600; word-break: break-all; }
  .sent .link { margin-left: auto; font-size: var(--t-sm); }
  .url { max-width: 0; width: 100%; overflow: hidden; text-overflow: ellipsis; }
  .host { color: var(--ink); }
  .path { color: var(--ink-3); }
  .lock { font-size: 9.5px; font-weight: 700; letter-spacing: 0.04em; color: var(--ok); background: var(--ok-soft); padding: 0 4px; border-radius: 3px; margin-right: 6px; vertical-align: 1px; font-family: var(--sans); }
  .method { font-family: var(--mono); font-size: 11px; font-weight: 700; letter-spacing: 0.02em; color: var(--ink-2); }
  .method.get { color: var(--info); }
  .method.post { color: var(--ok); }
  .method.put, .method.patch { color: var(--warn); }
  .method.delete { color: var(--fail); }
  .detail { overflow: auto; padding: 14px 18px 20px; min-width: 0; }
  .dh { display: flex; flex-direction: column; gap: 8px; padding-bottom: 12px; border-bottom: 1px solid var(--line); }
  .line { display: flex; gap: 10px; align-items: baseline; min-width: 0; }
  .full { word-break: break-all; font-size: 12.5px; }
  .meta { display: flex; flex-wrap: wrap; gap: 6px 14px; align-items: center; }
  .actions { display: flex; gap: 8px; align-items: center; }
  .detail h3 { margin: 16px 0 8px; display: flex; gap: 8px; align-items: center; }
  .cnt { font-weight: 500; letter-spacing: 0; text-transform: none; color: var(--ink-3); }
  .ct { text-transform: none; letter-spacing: 0; font-weight: 450; color: var(--ink-2); font-size: 11px; }
  .headers { width: 100%; border-collapse: collapse; font-size: 12px; }
  .headers th { text-align: left; font-weight: 600; color: var(--ink-2); padding: 3px 14px 3px 0; vertical-align: top; white-space: nowrap; width: 1%; }
  .headers td { padding: 3px 0; word-break: break-all; }
  .headers tr + tr th, .headers tr + tr td { border-top: 1px solid var(--line); }
  .body { margin: 0; padding: 12px 14px; background: var(--sunken); border-radius: var(--radius); font-family: var(--mono); font-size: 12px; line-height: 1.55; white-space: pre-wrap; word-break: break-all; max-height: 60vh; overflow: auto; }
  .body.hex { white-space: pre; word-break: normal; }
  .hint { padding: 40px 20px; text-align: center; }
  .hint p { max-width: 360px; margin: 6px auto 0; }
</style>
