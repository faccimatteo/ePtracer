<script lang="ts">
  import { backend } from './lib/backend'
  import { session } from './lib/session.svelte'
  import Launcher from './components/Launcher.svelte'
  import SessionView from './components/SessionView.svelte'

  type Theme = 'system' | 'light' | 'dark'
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

  // processes of this computer: Linux only (eBPF); elsewhere, devices only
  let local = $state(true)
  if (backend.available()) {
    backend.localTracing().then((ok) => {
      local = ok
    })
  }
  let theme = $state<Theme>((get(THEME) as Theme) || 'system')

  $effect(() => {
    if (theme === 'system') document.documentElement.removeAttribute('data-theme')
    else document.documentElement.setAttribute('data-theme', theme)
  })

  const idle = $derived(session.status === 'idle')

  function setTheme(t: Theme) {
    theme = t
    put(THEME, t)
  }
</script>

<div class="shell">
  {#if idle}
    <header class="top">
      <div class="brand">
        <span class="mark" aria-hidden="true"></span>
        <span class="name">ePtracer</span>
      </div>
      <div class="actions">
        {#if backend.available()}
          <button class="ghost" onclick={() => session.openRecording()} title="A session saved from here, or the output of eptracer --json">
            <svg viewBox="0 0 16 16" aria-hidden="true"><path d="M2 4.5V12a1.5 1.5 0 0 0 1.5 1.5h9A1.5 1.5 0 0 0 14 12V6.5A1.5 1.5 0 0 0 12.5 5H8L6.5 3H3.5A1.5 1.5 0 0 0 2 4.5Z" /></svg>
            Open recording…
          </button>
        {/if}
        <div class="seg theme" role="radiogroup" aria-label="Theme">
          <button class:on={theme === 'light'} onclick={() => setTheme('light')} title="Light">Light</button>
          <button class:on={theme === 'system'} onclick={() => setTheme('system')} title="Follow the system">Auto</button>
          <button class:on={theme === 'dark'} onclick={() => setTheme('dark')} title="Dark">Dark</button>
        </div>
      </div>
    </header>
  {/if}

  <main>
    {#if !backend.available()}
      <div class="empty">
        This page is the frontend of the ePtracer desktop app: start it with <code>wails dev</code>
        from <code>desktop/</code>.
      </div>
    {:else if idle}
      {#key local}<Launcher {local} />{/key}
    {:else}
      <SessionView />
    {/if}
  </main>
</div>

<style>
  .shell { display: flex; flex-direction: column; height: 100%; }
  .top { display: flex; align-items: center; justify-content: space-between; gap: 12px; padding: 10px 16px; border-bottom: 1px solid var(--line); }
  .brand { display: flex; align-items: center; gap: 9px; }
  .mark {
    width: 20px;
    height: 20px;
    border-radius: 6px;
    background:
      linear-gradient(var(--bg), var(--bg)) 5px 6px / 10px 2px no-repeat,
      linear-gradient(var(--bg), var(--bg)) 5px 12px / 6px 2px no-repeat,
      var(--ink);
  }
  .name { font-weight: 600; font-size: 15px; letter-spacing: -0.02em; }
  .actions { display: flex; align-items: center; gap: 10px; }
  .actions .ghost { display: inline-flex; align-items: center; gap: 7px; }
  .actions svg { width: 15px; height: 15px; fill: none; stroke: currentColor; stroke-width: 1.4; stroke-linecap: round; stroke-linejoin: round; }
  .theme button { padding: 3px 10px; font-size: var(--t-sm); }
  main { display: flex; flex-direction: column; flex: 1; min-width: 0; min-height: 0; overflow: auto; }
</style>
