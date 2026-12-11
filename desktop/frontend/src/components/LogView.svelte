<script lang="ts">
  import { clock } from '../lib/format'
  import { session } from '../lib/session.svelte'

  let onlyProblems = $state(false)

  const rows = $derived.by(() => {
    session.version
    const all = session.logs
    return onlyProblems ? all.filter((l) => l.level === 'error' || l.level === 'warn') : all.slice()
  })
</script>

<div class="wrap">
  <div class="tools">
    <label><input type="checkbox" bind:checked={onlyProblems} /> only warnings and errors</label>
  </div>
  <div class="list mono selectable">
    {#each rows as l (l.seq)}
      <div class="l {l.level}">
        <span class="muted">{clock(l.ts)}</span>
        <span class="lv">{l.level}</span>
        <span>{l.msg}</span>
      </div>
    {/each}
    {#if session.end?.stderr && session.end.reason !== 'stopped'}
      <div class="l error"><span class="lv">stderr</span><pre>{session.end.stderr}</pre></div>
    {/if}
    {#if !rows.length && !session.end?.stderr}<div class="empty">Nothing logged.</div>{/if}
  </div>
</div>

<style>
  .wrap { display: flex; flex-direction: column; flex: 1; min-height: 0; }
  .tools { padding: 10px 14px; }
  .list { flex: 1; overflow: auto; background: var(--panel); padding: 6px 0; border-top: 1px solid var(--border); }
  .l { display: flex; gap: 10px; padding: 1px 14px; }
  .lv { width: 48px; flex: none; text-transform: uppercase; font-size: 11px; color: var(--muted); padding-top: 1px; }
  .l.error .lv, .l.error { color: var(--fail); }
  .l.warn .lv { color: var(--warn); }
  pre { margin: 0; white-space: pre-wrap; font: inherit; }
</style>
