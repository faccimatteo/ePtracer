<script lang="ts">
  import { backend } from './lib/backend'
  import { session } from './lib/session.svelte'
  import Setup from './components/Setup.svelte'
  import AndroidSetup from './components/AndroidSetup.svelte'
  import SessionView from './components/SessionView.svelte'

  type Where = 'local' | 'android'
  const KEY = 'eptracer.where'
  function initial(): Where {
    try {
      return localStorage.getItem(KEY) === 'android' ? 'android' : 'local'
    } catch {
      return 'local'
    }
  }
  let where = $state<Where>(initial())

  function go(w: Where) {
    if (session.status !== 'idle') return
    where = w
    try {
      localStorage.setItem(KEY, w)
    } catch {}
  }
</script>

<div class="shell">
  <header>
    <div class="brand">ePtracer</div>
    <nav>
      <button class="where" class:active={where === 'local'} disabled={session.status !== 'idle'} onclick={() => go('local')}>This computer</button>
      <button class="where" class:active={where === 'android'} disabled={session.status !== 'idle'} onclick={() => go('android')}>Android device</button>
    </nav>
    {#if backend.available() && session.status === 'idle'}
      <button class="open" onclick={() => session.openRecording()} title="A session saved from here, or the output of eptracer --json">Open recording…</button>
    {/if}
  </header>

  {#if !backend.available()}
    <div class="empty">
      This page is the frontend of the ePtracer desktop app: start it with <code>wails dev</code>
      from <code>desktop/</code>.
    </div>
  {:else if session.status === 'idle'}
    {#if where === 'local'}<Setup />{:else}<AndroidSetup />{/if}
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
  .where { padding: 4px 12px; border-radius: 999px; font-size: 13px; color: var(--muted); background: none; border: 1px solid transparent; }
  .where.active { background: var(--row-sel); color: var(--text); }
  .where:disabled:not(.active) { opacity: 0.45; }
  .open { margin-left: auto; font-size: 13px; padding: 4px 12px; }
</style>
