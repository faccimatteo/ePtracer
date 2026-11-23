<script lang="ts">
  import { clock, num } from '../lib/format'
  import { session, type Notable } from '../lib/session.svelte'

  let fileQuery = $state('')
  let onlyWritten = $state(false)

  const data = $derived.by(() => {
    session.version
    const sum = session.sum
    const top = [...session.syscallCounts.entries()].sort((a, b) => b[1] - a[1])
    const q = fileQuery.trim().toLowerCase()
    const files = [...sum.files.values()]
      .filter((f) => (!onlyWritten || f.writes > 0) && (!q || f.path.toLowerCase().includes(q)))
      .sort((a, b) => b.opens - a.opens)
      // copies: the aggregates are mutated in place, and a row only redraws
      // when its object changes
      .map((f) => ({ ...f, pids: new Set(f.pids) }))
    // activity: at most 120 bars over the whole session
    const secs = [...sum.perSecond.keys()].sort((a, b) => a - b)
    let bars: { t: number; n: number }[] = []
    if (secs.length) {
      const first = secs[0]
      const span = secs[secs.length - 1] - first + 1
      const per = Math.max(1, Math.ceil(span / 120))
      const buckets = new Array(Math.ceil(span / per)).fill(0)
      for (const [s, n] of sum.perSecond) buckets[Math.floor((s - first) / per)] += n
      bars = buckets.map((n, i) => ({ t: first + i * per, n: n / per }))
    }
    return {
      top,
      topMax: top[0]?.[1] ?? 1,
      files: files.slice(0, 300),
      fileCount: files.length,
      programs: sum.programs.slice(),
      execMemory: sum.execMemory.slice(),
      privileges: sum.privileges.slice(),
      bars,
      barMax: Math.max(1, ...bars.map((b) => b.n)),
    }
  })

  const startSec = $derived(Math.floor(session.startedAt / 1000))
  const W = 600
  const H = 90
</script>

{#snippet notable(title: string, hint: string, list: Notable[], empty: string, warnIf?: (n: Notable) => boolean)}
  <section class="card">
    <h3>{title} <span class="count">{num(list.length)}</span></h3>
    <p class="hint muted">{hint}</p>
    {#if !list.length}
      <p class="muted small">{empty}</p>
    {:else}
      <div class="scroll">
        <table class="grid">
          <tbody>
            {#each list.slice(-300).reverse() as n}
              <tr class:warnrow={warnIf?.(n)}>
                <td class="mono muted">{clock(n.ts)}</td>
                <td class="mono muted">{n.pid}</td>
                <td class="mono">{n.name}</td>
                <td class="mono what selectable" title={n.what}>{n.what}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}
  </section>
{/snippet}

<div class="sum">
  <section class="card wide">
    <h3>Activity <span class="count">system calls per second</span></h3>
    {#if data.bars.length}
      <svg viewBox="0 0 {W} {H + 16}" preserveAspectRatio="none" class="chart" role="img" aria-label="system calls per second">
        {#each data.bars as b, i}
          {@const bw = W / data.bars.length}
          {@const h = Math.max(1, (b.n / data.barMax) * H)}
          <rect x={i * bw + 0.5} y={H - h} width={Math.max(1, bw - 1)} height={h} rx="1" class="bar">
            <title>+{b.t - startSec}s: {Math.round(b.n)} per second</title>
          </rect>
        {/each}
        <line x1="0" x2={W} y1={H + 0.5} y2={H + 0.5} class="axis" />
      </svg>
      <div class="axislabels muted small">
        <span>+{Math.max(0, data.bars[0].t - startSec)}s</span>
        <span>peak {num(Math.round(data.barMax))}/s</span>
        <span>+{Math.max(0, data.bars[data.bars.length - 1].t - startSec)}s</span>
      </div>
    {:else}
      <p class="muted small">No system call yet.</p>
    {/if}
  </section>

  <section class="card">
    <h3>Most frequent</h3>
    {#each data.top.slice(0, 12) as [name, n] (name)}
      <div class="hbar">
        <span class="mono name">{name}</span>
        <span class="track"><span class="fill" style="width: {(100 * n) / data.topMax}%"></span></span>
        <span class="mono muted n">{num(n)}</span>
      </div>
    {/each}
  </section>

  <section class="card files">
    <h3>Files opened <span class="count">{num(data.fileCount)}</span></h3>
    <div class="row">
      <input type="search" placeholder="Filter paths" bind:value={fileQuery} />
      <label class="small"><input type="checkbox" bind:checked={onlyWritten} /> written only</label>
    </div>
    <div class="scroll">
      <table class="grid">
        <thead><tr><th>Path</th><th class="r">opens</th><th class="r">for writing</th><th class="r">pids</th></tr></thead>
        <tbody>
          {#each data.files as f (f.path)}
            <tr>
              <td class="mono path selectable" title={f.path}>{f.relative ? '…/' : ''}{f.path}</td>
              <td class="mono r">{num(f.opens)}</td>
              <td class="mono r" class:warn={f.writes > 0}>{f.writes ? num(f.writes) : ''}</td>
              <td class="mono r muted">{f.pids.size}</td>
            </tr>
          {/each}
        </tbody>
      </table>
      {#if !data.files.length}<p class="muted small pad">No file opened{fileQuery || onlyWritten ? ' matches' : ''}.</p>{/if}
    </div>
  </section>

  {@render notable('Programs executed', 'execve: what the target started.', data.programs, 'No program executed.')}
  {@render notable(
    'Executable memory',
    'mmap / mprotect with PROT_EXEC. Writable and executable, or anonymous, memory is how JITs, packers and loaded payloads look.',
    data.execMemory,
    'No memory made executable.',
    (n) => n.what.includes('writable'),
  )}
  {@render notable(
    'Privileges and the system',
    'setuid, setgid, capset, prctl, ptrace, mount, keyctl, chown.',
    data.privileges,
    'None of these calls.',
    (n) => n.name === 'ptrace' || n.name === 'setuid' || n.name === 'capset',
  )}
</div>

<style>
  .sum {
    flex: 1;
    overflow: auto;
    padding: 12px 14px;
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(420px, 1fr));
    gap: 12px;
    align-content: start;
  }
  .wide { grid-column: 1 / -1; }
  .card { padding: 12px 14px; min-width: 0; }
  h3 { display: flex; gap: 8px; align-items: baseline; }
  .count { font-size: 11px; text-transform: none; letter-spacing: 0; font-weight: 400; }
  .hint { font-size: 12px; margin: -4px 0 8px; }
  .small { font-size: 12px; }
  .pad { padding: 8px; }
  .chart { width: 100%; height: 106px; display: block; }
  .bar { fill: var(--accent); opacity: 0.8; }
  .bar:hover { opacity: 1; }
  .axis { stroke: var(--border); }
  .axislabels { display: flex; justify-content: space-between; }
  .hbar { display: grid; grid-template-columns: 90px 1fr 70px; gap: 8px; align-items: center; font-size: 12.5px; padding: 2px 0; }
  .track { height: 8px; background: var(--panel-2); border-radius: 4px; overflow: hidden; }
  .fill { display: block; height: 100%; background: var(--accent); border-radius: 4px; }
  .n { text-align: right; }
  .row { display: flex; gap: 10px; align-items: center; margin-bottom: 8px; }
  .row input { flex: 1; }
  .scroll { max-height: 300px; overflow: auto; border: 1px solid var(--border); border-radius: 6px; }
  .files .scroll { max-height: 340px; }
  .path, .what { max-width: 420px; overflow: hidden; text-overflow: ellipsis; }
  .r { text-align: right; }
  tr.warnrow td { color: var(--fail); }
</style>
