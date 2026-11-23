<script lang="ts">
  import { backend } from './lib/backend'
  import { session } from './lib/session.svelte'
  import Setup from './components/Setup.svelte'
  import SessionView from './components/SessionView.svelte'
</script>

<div class="shell">
  <header>
    <div class="brand">ePtracer</div>
    <nav>
      <span class="where active">This computer</span>
      <span class="where soon" title="Coming next: an Android device over adb">Android device</span>
    </nav>
  </header>

  {#if !backend.available()}
    <div class="empty">
      This page is the frontend of the ePtracer desktop app: start it with <code>wails dev</code>
      from <code>desktop/</code>.
    </div>
  {:else if session.status === 'idle'}
    <Setup />
  {:else}
    <SessionView />
  {/if}
</div>

<style>
  .shell { display: flex; flex-direction: column; height: 100%; }
  header {
    display: flex;
    align-items: center;
    gap: 24px;
    padding: 10px 18px;
    background: var(--panel);
    border-bottom: 1px solid var(--border);
  }
  .brand { font-weight: 700; letter-spacing: 0.02em; }
  nav { display: flex; gap: 6px; }
  .where { padding: 4px 10px; border-radius: 999px; font-size: 13px; color: var(--muted); }
  .where.active { background: var(--row-sel); color: var(--text); }
  .where.soon { opacity: 0.55; }
</style>
