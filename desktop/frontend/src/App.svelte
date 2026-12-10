<script lang="ts">
  import { backend } from './lib/backend'
  import { session } from './lib/session.svelte'
  import Setup from './components/Setup.svelte'
  import AndroidSetup from './components/AndroidSetup.svelte'
  import SessionView from './components/SessionView.svelte'

  type Where = 'local' | 'android'
  type Theme = 'system' | 'light' | 'dark'
  const KEY = 'eptracer.where'
  const THEME = 'eptracer.theme'
  const get = (k: string) => {
    try {
      return localStorage.getItem(k)
    } catch {
      return null
    }
  }
  const put = (k: string, v: string) => {
    try {
      localStorage.setItem(k, v)
    } catch {}
  }

  let where = $state<Where>(get(KEY) === 'android' ? 'android' : 'local')
  // processes of this computer: Linux only (eBPF); elsewhere, devices only
  let local = $state(true)
  if (backend.available()) {
    backend.localTracing().then((ok) => {
      local = ok
      if (!ok) where = 'android'
    })
  }
  let theme = $state<Theme>((get(THEME) as Theme) || 'system')

  $effect(() => {
    if (theme === 'system') document.documentElement.removeAttribute('data-theme')
    else document.documentElement.setAttribute('data-theme', theme)
  })

  const idle = $derived(session.status === 'idle')

  function go(w: Where) {
    if (!idle) return
    where = w
    put(KEY, w)
  }
  function setTheme(t: Theme) {
    theme = t
    put(THEME, t)
  }
</script>

<div class="shell">
  <aside>
    <div class="brand">
      <span class="mark" aria-hidden="true"></span>
      <span class="name">ePtracer</span>
    </div>

    <nav aria-label="Target">
      <h3>Trace</h3>
      {#if local}
        <button class="nav" class:active={where === 'local'} disabled={!idle && where !== 'local'} onclick={() => go('local')}>
          <svg viewBox="0 0 16 16" aria-hidden="true"><rect x="1.5" y="2.5" width="13" height="9" rx="1.5" /><path d="M5.5 14h5M8 11.5V14" /></svg>
          This computer
        </button>
      {/if}
      <button class="nav" class:active={where === 'android'} disabled={!idle && where !== 'android'} onclick={() => go('android')}>
        <svg viewBox="0 0 16 16" aria-hidden="true"><rect x="4" y="1.5" width="8" height="13" rx="1.6" /><path d="M7 12.5h2" /></svg>
        Android device
      </button>
      {#if backend.available()}
        <button class="nav" disabled={!idle} onclick={() => session.openRecording()} title="A session saved from here, or the output of eptracer --json">
          <svg viewBox="0 0 16 16" aria-hidden="true"><path d="M2 4.5V12a1.5 1.5 0 0 0 1.5 1.5h9A1.5 1.5 0 0 0 14 12V6.5A1.5 1.5 0 0 0 12.5 5H8L6.5 3H3.5A1.5 1.5 0 0 0 2 4.5Z" /></svg>
          Open recording…
        </button>
      {/if}
    </nav>

    {#if !idle}
      <div class="live" class:on={session.status === 'running'}>
        <span class="dot"></span>
        {session.status === 'running' ? 'Tracing' : session.status === 'ended' ? 'Session ended' : 'Starting'}
      </div>
    {/if}

    <div class="foot">
      <div class="seg theme" role="radiogroup" aria-label="Theme">
        <button class:on={theme === 'light'} onclick={() => setTheme('light')} title="Light">Light</button>
        <button class:on={theme === 'system'} onclick={() => setTheme('system')} title="Follow the system">Auto</button>
        <button class:on={theme === 'dark'} onclick={() => setTheme('dark')} title="Dark">Dark</button>
      </div>
    </div>
  </aside>

  <main>
    {#if !backend.available()}
      <div class="empty">
        This page is the frontend of the ePtracer desktop app: start it with <code>wails dev</code>
        from <code>desktop/</code>.
      </div>
    {:else if idle}
      {#if where === 'local' && local}<Setup />{:else}<AndroidSetup />{/if}
    {:else}
      <SessionView />
    {/if}
  </main>
</div>

<style>
  .shell { display: grid; grid-template-columns: 208px minmax(0, 1fr); height: 100%; }
  aside {
    display: flex;
    flex-direction: column;
    gap: 22px;
    padding: 16px 12px;
    background: var(--surface);
    border-right: 1px solid var(--line);
    min-height: 0;
  }
  .brand { display: flex; align-items: center; gap: 9px; padding: 2px 8px; }
  .mark {
    width: 20px;
    height: 20px;
    border-radius: 6px;
    background:
      linear-gradient(var(--accent-ink), var(--accent-ink)) 5px 6px / 10px 2px no-repeat,
      linear-gradient(var(--accent-ink), var(--accent-ink)) 5px 12px / 6px 2px no-repeat,
      var(--accent);
  }
  .name { font-weight: 680; font-size: 15px; letter-spacing: -0.01em; }
  nav { display: flex; flex-direction: column; gap: 2px; }
  nav h3 { padding: 0 8px 6px; }
  .nav {
    display: flex;
    align-items: center;
    gap: 9px;
    border: none;
    background: none;
    text-align: left;
    padding: 7px 8px;
    color: var(--ink-2);
    font-weight: 520;
  }
  .nav:hover:not(:disabled) { background: var(--sunken); color: var(--ink); }
  .nav.active { background: var(--accent-soft); color: var(--accent); }
  .nav.active:hover:not(:disabled) { background: var(--accent-soft); color: var(--accent); }
  .nav svg { width: 16px; height: 16px; fill: none; stroke: currentColor; stroke-width: 1.4; stroke-linecap: round; stroke-linejoin: round; flex: none; }
  .live { display: flex; align-items: center; gap: 8px; padding: 0 8px; font-size: var(--t-sm); color: var(--ink-3); }
  .dot { width: 7px; height: 7px; border-radius: 50%; background: var(--ink-3); }
  .live.on { color: var(--live); font-weight: 560; }
  .live.on .dot { background: var(--live); animation: pulse 1.6s ease-in-out infinite; }
  @keyframes pulse { 50% { opacity: 0.35; } }
  .foot { margin-top: auto; }
  .theme { display: flex; }
  .theme button { flex: 1; padding: 3px 0; font-size: var(--t-sm); }
  main { display: flex; flex-direction: column; min-width: 0; min-height: 0; }
</style>
