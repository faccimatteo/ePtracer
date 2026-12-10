<script lang="ts">
  // A user stack, innermost first. A frame without a symbol offers the
  // --stack-at that takes a stack each time that code runs; `mark` is the
  // frame to point at, and `dim` the ones that are only plumbing.
  import { frameName, frameWhere, stackAtSpec } from '../lib/format'
  import type { Frame } from '../lib/types'

  let { frames, mark = -1, dim }: { frames: Frame[]; mark?: number; dim?: (f: Frame) => boolean } = $props()
  let copied = $state<string | null>(null)

  // the null return address some unwinds end with
  const shown = $derived(frames.filter((x, i) => !(i === frames.length - 1 && /^0x0*$/.test(x.addr))))

  async function copy(spec: string) {
    try {
      await navigator.clipboard.writeText(spec)
      copied = spec
      setTimeout(() => (copied = null), 1500)
    } catch {
      copied = null
    }
  }
</script>

<ol class="frames mono selectable">
  {#each shown as f, i}
    {@const spec = stackAtSpec(f)}
    <li class:unnamed={!f.sym} class:mark={i === mark} class:dim={dim?.(f)}>
      <span class="fn" title={f.module ?? f.addr}>{frameName(f)}</span>
      {#if frameWhere(f)}<span class="muted small"> {frameWhere(f)}</span>{/if}
      {#if !f.sym && spec}
        <button class="tiny" title="Copies --stack-at {spec}: a stack each time this code runs" onclick={() => copy(spec)}>
          {copied === spec ? 'copied' : '--stack-at'}
        </button>
      {/if}
    </li>
  {/each}
</ol>

<style>
  .frames { margin: 0 0 10px; padding: 0; list-style: none; font-size: 12px; }
  .frames li { padding: 1px 0 1px 10px; border-left: 2px solid var(--line); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .frames li:first-child { font-weight: 600; }
  .frames li.unnamed .fn { color: var(--ink-3); }
  .frames li.dim { color: var(--ink-3); font-weight: 400; }
  .frames li.mark { border-left-color: var(--accent); color: var(--ink); font-weight: 600; background: var(--accent-soft); }
  .tiny { font-size: 11px; padding: 0 6px; margin-left: 6px; }
</style>
