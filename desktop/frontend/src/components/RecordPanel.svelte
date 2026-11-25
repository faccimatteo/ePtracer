<script lang="ts">
  // The right-hand panel of both setup screens: what to record, the target
  // picked, and the one button that starts it all.
  import type { Snippet } from 'svelte'
  import { session } from '../lib/session.svelte'

  let {
    targetText,
    targetHint,
    ready,
    blocker,
    onstart,
    children,
    after,
  }: {
    targetText: string
    targetHint: string
    ready: boolean
    blocker: string
    onstart: () => void
    children: Snippet
    after?: Snippet
  } = $props()
</script>

<aside class="panel">
  <div class="body">
    <h3>Record</h3>
    <div class="opts">{@render children()}</div>
    {#if after}{@render after()}{/if}
  </div>

  <div class="go">
    <div class="target" class:none={!targetText}>
      <span class="label">Target</span>
      {#if targetText}
        <b class="selectable" title={targetText}>{targetText}</b>
        <span class="muted small">{targetHint}</span>
      {:else}
        <span class="muted">Nothing picked yet</span>
      {/if}
    </div>
    {#if session.error}<p class="err selectable">{session.error}</p>{/if}
    <button class="primary start" disabled={!ready} onclick={onstart}>Start tracing</button>
    {#if !ready && blocker}<p class="why">{blocker}</p>{/if}
  </div>
</aside>

<style>
  .panel {
    display: flex;
    flex-direction: column;
    min-height: 0;
    background: var(--surface);
    border-left: 1px solid var(--line);
  }
  .body { flex: 1; overflow: auto; padding: 22px 20px 8px; }
  .opts { margin-top: 6px; }
  .go { padding: 14px 20px 18px; border-top: 1px solid var(--line); display: flex; flex-direction: column; gap: 10px; background: var(--surface-2); }
  .target { display: flex; flex-direction: column; gap: 1px; min-width: 0; }
  .target b { font-weight: 600; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .label { font-size: var(--t-xs); font-weight: 600; text-transform: uppercase; letter-spacing: 0.06em; color: var(--ink-3); }
  .start { width: 100%; padding: 9px 12px; font-size: 14px; }
  .why { margin: 0; font-size: var(--t-sm); color: var(--ink-3); text-align: center; }
  .err { margin: 0; font-size: var(--t-sm); color: var(--fail); max-height: 120px; overflow: auto; }
</style>
