<script lang="ts">
  // A top-down flame graph (an icicle): the outermost frames at the top, each
  // block as wide as the samples it is on the stack of. Click a block to zoom
  // into it; the path above it stays as a breadcrumb.
  import type { StackStat } from '../lib/session.svelte'
  import { isUnnamed } from '../lib/format'

  let { stacks, version, query = '' }: { stacks: Map<string, StackStat>; version: number; query?: string } =
    $props()

  interface Node {
    name: string
    value: number
    self: number
    children: Map<string, Node>
  }

  const ROW = 20
  const MIN_PX = 2 // narrower blocks are not drawn

  const root = $derived.by(() => {
    version
    const r: Node = { name: 'all samples', value: 0, self: 0, children: new Map() }
    for (const s of stacks.values()) {
      r.value += s.count
      let n = r
      for (let i = s.frames.length - 1; i >= 0; i--) {
        const name = s.frames[i]
        let c = n.children.get(name)
        if (!c) n.children.set(name, (c = { name, value: 0, self: 0, children: new Map() }))
        c.value += s.count
        n = c
      }
      n.self += s.count
    }
    return r
  })

  // the zoom, as the names from the root: it survives new samples
  let path = $state<string[]>([])
  const focus = $derived.by(() => {
    const chain: Node[] = [root]
    for (const name of path) {
      const c = chain[chain.length - 1].children.get(name)
      if (!c) break
      chain.push(c)
    }
    return chain
  })

  let width = $state(800)

  interface Block {
    node: Node
    x: number
    w: number
    depth: number
    path: string[]
  }

  const layout = $derived.by(() => {
    const top = focus[focus.length - 1]
    const out: Block[] = []
    let maxDepth = 0
    const scale = top.value ? width / top.value : 0
    const walk = (n: Node, x: number, depth: number, p: string[]) => {
      const w = n.value * scale
      if (w < MIN_PX) return
      out.push({ node: n, x, w, depth, path: p })
      if (depth > maxDepth) maxDepth = depth
      let cx = x
      const kids = [...n.children.values()].sort((a, b) => b.value - a.value)
      for (const c of kids) {
        walk(c, cx, depth + 1, [...p, c.name])
        cx += c.value * scale
      }
    }
    walk(top, 0, 0, path.slice(0, focus.length - 1))
    return { blocks: out, height: (maxDepth + 1) * ROW }
  })

  let hover = $state<Block | null>(null)

  const q = $derived(query.trim().toLowerCase())

  function hue(name: string): number {
    let h = 0
    for (let i = 0; i < name.length; i++) h = (h * 31 + name.charCodeAt(i)) >>> 0
    return h
  }
  // warm, distinct but quiet: the classic flame graph palette
  function color(name: string, isRoot: boolean): string {
    if (isRoot) return 'var(--panel-2)'
    // frames without a symbol: cool greys by file, so the named code stands
    // out and the libraries still tell apart
    if (isUnnamed(name)) return `hsl(${200 + (hue(name) % 30)}, 12%, ${66 + ((hue(name) >> 4) % 12)}%)`
    const h = hue(name)
    return `hsl(${10 + (h % 40)}, ${55 + (h % 20)}%, ${62 + ((h >> 5) % 12)}%)`
  }

  function zoom(b: Block) {
    // the root of the view zooms out one level
    if (b.depth === 0) path = path.slice(0, Math.max(0, focus.length - 2))
    else path = b.path
  }

  const pct = (n: number) => (root.value ? ((100 * n) / root.value).toFixed(1) + '%' : '')
</script>

<div class="fg">
  <div class="crumbs">
    {#if focus.length > 1}
      <button class="crumb" onclick={() => (path = [])}>all</button>
      {#each focus.slice(1) as n, i}
        <span class="muted">›</span>
        <button class="crumb mono" onclick={() => (path = path.slice(0, i + 1))}>{n.name}</button>
      {/each}
    {:else}
      <span class="muted small">Click a block to zoom in, the top block to zoom out. Wider = more samples on the stack.</span>
    {/if}
  </div>
  <div class="area">
    <div class="canvas" style="height: {layout.height}px" bind:clientWidth={width}>
      {#each layout.blocks as b (b.path.join('\n') + '#' + b.depth)}
        {@const match = q && b.node.name.toLowerCase().includes(q)}
        <button
          class="blk mono"
          class:dim={q && !match}
          class:match
          style="left: {b.x}px; top: {b.depth * ROW}px; width: {Math.max(1, b.w - 1)}px; background: {color(b.node.name, b.depth === 0 && focus.length === 1)}"
          onclick={() => zoom(b)}
          onmouseenter={() => (hover = b)}
          onmouseleave={() => (hover = null)}
        >
          {#if b.w > 28}{b.depth === 0 && focus.length === 1 ? `all samples (${b.node.value})` : b.node.name}{/if}
        </button>
      {/each}
    </div>
  </div>
  <div class="status mono">
    {#if hover}
      <b>{hover.node.name}</b>
      <span class="muted">· {hover.node.value} samples ({pct(hover.node.value)} of all) · running itself in {hover.node.self} ({pct(hover.node.self)})</span>
    {:else}
      <span class="muted">{root.value} samples</span>
    {/if}
  </div>
</div>

<style>
  .fg { display: flex; flex-direction: column; flex: 1; min-height: 0; }
  .crumbs { display: flex; gap: 6px; align-items: center; padding: 6px 14px; min-height: 32px; flex-wrap: wrap; }
  .crumb { font-size: 12px; padding: 1px 8px; }
  .small { font-size: 12px; }
  .area { flex: 1; overflow-y: auto; overflow-x: hidden; padding: 0 14px; }
  .canvas { position: relative; }
  .blk {
    position: absolute;
    height: 19px;
    border: none;
    border-radius: 2px;
    padding: 0 4px;
    font-size: 11.5px;
    line-height: 19px;
    color: #1b1f24;
    text-align: left;
    overflow: hidden;
    white-space: nowrap;
    text-overflow: ellipsis;
    cursor: pointer;
  }
  .blk:hover { filter: brightness(0.9); }
  .blk.dim { opacity: 0.25; }
  .blk.match { outline: 2px solid var(--accent); outline-offset: -2px; }
  .status { padding: 6px 14px; border-top: 1px solid var(--border); font-size: 12px; background: var(--panel); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
</style>
