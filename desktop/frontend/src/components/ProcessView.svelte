<script lang="ts">
  import { clock, procName } from '../lib/format'
  import { session } from '../lib/session.svelte'

  const rows = $derived.by(() => {
    session.version
    return [...session.procs.values()].sort((a, b) => a.startTs - b.startTs).map((p) => ({ ...p }))
  })
</script>

<div class="wrap">
  {#if !rows.length}
    <div class="empty">No process seen yet.</div>
  {:else}
    <table class="grid">
      <thead>
        <tr><th>PID</th><th>Parent</th><th>Name</th><th>How</th><th>Started</th><th>Ended</th><th>Command line</th></tr>
      </thead>
      <tbody>
        {#each rows as p (p.pid)}
          <tr class:gone={!!p.exit}>
            <td class="mono">{p.pid}</td>
            <td class="mono muted">{p.ppid ?? ''}</td>
            <td>{procName(p.comm, p.cmdline)}</td>
            <td class="muted">{p.via}</td>
            <td class="mono muted">{clock(p.startTs)}</td>
            <td class="mono muted">{p.exitTs ? `${clock(p.exitTs)} (${p.exit})` : ''}</td>
            <td class="mono cmd selectable" title={p.cmdline}>{p.cmdline}</td>
          </tr>
        {/each}
      </tbody>
    </table>
  {/if}
</div>

<style>
  .wrap { flex: 1; overflow: auto; background: var(--panel); }
  .cmd { max-width: 600px; overflow: hidden; text-overflow: ellipsis; }
  tr.gone td { opacity: 0.6; }
</style>
