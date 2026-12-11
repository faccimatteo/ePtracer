<script lang="ts">
  // An "i" that explains, on hover or keyboard focus: the screen keeps one
  // short line, the details are here for whoever wants them.
  import type { Snippet } from 'svelte'

  let { label = 'More about this', children }: { label?: string; children: Snippet } = $props()
  const id = 'info-' + Math.random().toString(36).slice(2, 8)
</script>

<span class="info">
  <button
    type="button"
    class="i"
    aria-label={label}
    aria-describedby={id}
    onclick={(e) => {
      // inside a preset card or a label: explain, do not toggle
      e.preventDefault()
      e.stopPropagation()
    }}
  >
    <svg viewBox="0 0 16 16" aria-hidden="true"><circle cx="8" cy="8" r="6.5" /><path d="M8 7.2v4M8 4.8v.1" /></svg>
  </button>
  <span class="tip" role="tooltip" {id}>{@render children()}</span>
</span>

<style>
  .info { position: relative; display: inline-flex; vertical-align: middle; }
  .i {
    display: inline-grid;
    place-items: center;
    width: 18px;
    height: 18px;
    padding: 0;
    border: none;
    border-radius: 50%;
    background: none;
    color: var(--ink-3);
    cursor: help;
  }
  .i:hover, .i:focus-visible { color: var(--ink); }
  .i svg { width: 14px; height: 14px; fill: none; stroke: currentColor; stroke-width: 1.4; stroke-linecap: round; }
  .tip {
    position: absolute;
    z-index: 30;
    top: calc(100% + 6px);
    left: 50%;
    transform: translateX(-50%);
    width: max-content;
    max-width: 300px;
    padding: 10px 12px;
    border-radius: var(--radius-sm);
    background: var(--raised);
    border: 1px solid var(--line);
    box-shadow: 0 8px 24px rgb(0 0 0 / 28%);
    color: var(--ink-2);
    font-size: var(--t-sm);
    font-weight: 400;
    line-height: 1.45;
    letter-spacing: 0;
    text-align: left;
    white-space: normal;
    opacity: 0;
    visibility: hidden;
    pointer-events: none;
    transition: opacity 0.12s;
  }
  .info:hover .tip, .i:focus-visible + .tip { opacity: 1; visibility: visible; }
  .tip :global(b) { color: var(--ink); font-weight: 560; }
  .tip :global(code) { font-family: var(--mono); color: var(--ink); }
</style>
