<script lang="ts">
  import AppIcon from './AppIcon.svelte'
  import { appIcon, fileIcon, prefetchAppIcons } from '../lib/icons.svelte'
  // The first screen: one search over every target there is, the processes of
  // this computer, the apps of each Android device plugged in, and the targets
  // traced lately. Picking one leads to TraceSetup.
  import { onMount, tick } from 'svelte'
  import { backend } from '../lib/backend'
  import { deviceLink } from '../lib/format'
  import { ago, forget, recents, type Choice, type Recent } from '../lib/launch'
  import type { AndroidDevice, AndroidInfo, AndroidPackage, CheckItem, Preflight, Process } from '../lib/types'
  import TraceSetup from './TraceSetup.svelte'

  let { local }: { local: boolean } = $props()

  // ---- this computer
  let pf = $state<Preflight | null>(null)
  let procs = $state<Process[]>([])
  let procErr = $state('')
  let allUsers = $state(false)

  // ---- Android devices, each inspected once, apps listed when it can trace
  let devices = $state<AndroidDevice[]>([])
  let devErr = $state('')
  let infos = $state<Record<string, AndroidInfo | 'checking'>>({})
  let apps = $state<Record<string, AndroidPackage[]>>({})
  let withSystem = $state(false)

  let query = $state('')
  let source = $state<string>('all') // 'all', 'local', or a device serial
  let expanded = $state<Record<string, boolean>>({})
  let checksOf = $state<string | null>(null)
  let cursor = $state(0)
  let choice = $state<Choice | null>(null)
  let recent = $state<Recent[]>(recents())
  let input: HTMLInputElement | undefined = $state()

  onMount(() => {
    if (local) {
      backend.preflight().then((p) => (pf = p))
      loadProcs()
    }
    loadDevices()
    const t = setInterval(() => {
      if (choice) return
      if (local) loadProcs()
      loadDevices()
    }, 4000)
    input?.focus()
    return () => clearInterval(t)
  })

  async function loadProcs() {
    try {
      procs = await backend.processes()
      procErr = ''
    } catch (e) {
      procErr = String(e)
    }
  }

  async function loadDevices() {
    try {
      const now = await backend.androidDevices()
      devErr = ''
      devices = now
      for (const d of now) if (d.state === 'device' && !infos[d.serial]) inspect(d.serial)
    } catch (e) {
      devErr = String(e)
    }
  }

  async function inspect(serial: string) {
    infos[serial] = 'checking'
    try {
      const info = await backend.androidInspect(serial)
      infos[serial] = info
      if (canTrace(info)) loadApps(serial)
    } catch (e) {
      delete infos[serial]
      devErr = String(e)
    }
  }

  async function loadApps(serial: string) {
    try {
      apps[serial] = await backend.androidPackages(serial, withSystem)
      // running apps first: the likely targets
      prefetchAppIcons(serial, [...apps[serial]].sort((a, b) => Number(b.running) - Number(a.running)).map((p) => p.name))
    } catch (e) {
      devErr = String(e)
    }
  }

  function reloadApps() {
    for (const s of Object.keys(apps)) loadApps(s)
  }

  const canTrace = (i: AndroidInfo | 'checking' | undefined): boolean =>
    !!i && i !== 'checking' && i.root && !i.binaryErr && i.supported

  // ---- sources: this computer, then each device
  type Source = { id: string; name: string; detail: string; state: 'ok' | 'wait' | 'fail'; items: CheckItem[] | null }
  const sources = $derived.by(() => {
    const out: Source[] = []
    if (local) {
      out.push({
        id: 'local',
        name: 'This computer',
        detail: !pf ? 'checking' : pf.binaryErr ? pf.binaryErr : !pf.supported ? 'kernel not supported' : pf.elevation.mode === 'none' ? 'pkexec missing' : 'ready',
        state: !pf ? 'wait' : pf.supported && !pf.binaryErr && pf.elevation.mode !== 'none' ? 'ok' : 'fail',
        items: pf?.items ?? null,
      })
    }
    for (const d of devices) {
      const i = infos[d.serial]
      const name = d.model || d.serial
      if (d.state !== 'device') {
        out.push({ id: d.serial, name, detail: d.state === 'unauthorized' ? 'allow USB debugging on the device' : d.state, state: 'wait', items: null })
      } else if (!i || i === 'checking') {
        out.push({ id: d.serial, name, detail: 'checking…', state: 'wait', items: null })
      } else {
        out.push({
          id: d.serial,
          name,
          detail: canTrace(i) ? `Android ${i.android} · ${deviceLink(d)}` : !i.root ? 'no root' : i.binaryErr ? 'ePtracer missing' : 'not supported',
          state: canTrace(i) ? 'ok' : 'fail',
          items: i.items,
        })
      }
    }
    return out
  })

  // ---- the rows of the list, in groups
  // img: where its icon comes from; none: a neutral tile (a program, no app)
  type Img = { file: string } | { serial: string; pkg: string } | null
  type Row = { key: string; group: string; title: string; detail: string; tag?: string; choice: Choice | null; recent?: Recent; mono?: boolean; img?: Img }
  type Group = { id: string; title: string; rows: Row[]; more: number; tool?: 'users' | 'system' }

  const q = $derived(query.trim().toLowerCase())
  const looksLikePath = $derived(/^(\/|\.\/|~\/)/.test(query.trim()))
  const LIMIT = 8

  function cap(id: string, rows: Row[]): [Row[], number] {
    const n = q || expanded[id] ? 200 : LIMIT
    return [rows.slice(0, n), Math.max(0, rows.length - n)]
  }

  const groups = $derived.by(() => {
    const out: Group[] = []
    // recent targets, matched to what is there now
    if (!q && source === 'all' && recent.length) {
      const rows: Row[] = []
      for (const r of recent) {
        if (r.kind === 'proc') {
          if (!local) continue
          const p = procs.find((x) => x.comm === r.comm && x.mine) ?? procs.find((x) => x.comm === r.comm)
          rows.push({ key: 'r:' + r.comm, group: 'recent', title: r.comm, detail: p ? `this computer · PID ${p.pid}` : 'this computer · not running', tag: ago(r.ts), choice: p ? { kind: 'proc', proc: p } : null, recent: r, img: p?.icon ? { file: p.icon } : null })
        } else if (r.kind === 'program') {
          if (!local) continue
          rows.push({ key: 'r:' + r.program + r.args, group: 'recent', title: [r.program.split('/').pop(), r.args].filter(Boolean).join(' '), detail: 'this computer · program', tag: ago(r.ts), choice: { kind: 'program', program: r.program, args: r.args }, recent: r, mono: true })
        } else {
          const pkg = apps[r.serial]?.find((x) => x.name === r.pkg)
          const here = devices.some((d) => d.serial === r.serial && d.state === 'device')
          rows.push({ key: 'r:' + r.serial + r.pkg, group: 'recent', title: r.pkg, detail: `${r.model} · ${pkg ? (pkg.running ? 'running' : 'installed') : here ? 'checking…' : 'not connected'}`, tag: ago(r.ts), choice: pkg ? { kind: 'app', serial: r.serial, model: r.model, pkg } : null, recent: r, mono: true, img: here ? { serial: r.serial, pkg: r.pkg } : null })
        }
      }
      if (rows.length) out.push({ id: 'recent', title: 'Recent', rows, more: 0 })
    }
    // this computer
    if (local && (source === 'all' || source === 'local')) {
      const rows: Row[] = []
      if (looksLikePath) rows.push({ key: 'run', group: 'local', title: `Run ${query.trim()}`, detail: 'new process', choice: { kind: 'program', program: query.trim().split(/\s+/)[0], args: query.trim().split(/\s+/).slice(1).join(' ') }, mono: true })
      const ps = procs
        .filter((p) => allUsers || p.mine)
        .filter((p) => !q || String(p.pid) === q || p.comm.toLowerCase().includes(q) || p.cmdline.toLowerCase().includes(q))
        .map<Row>((p) => ({ key: 'p:' + p.pid, group: 'local', title: p.comm, detail: `PID ${p.pid} · ${p.cmdline || p.user}`, choice: { kind: 'proc', proc: p }, img: p.icon ? { file: p.icon } : null }))
      const [shown, more] = cap('local', ps)
      rows.push(...shown)
      if (!looksLikePath && (!q || 'start a program'.includes(q)))
        rows.push({ key: 'prog', group: 'local', title: 'Start a program…', detail: 'by path or name', choice: { kind: 'program', program: '', args: '' } })
      out.push({ id: 'local', title: 'This computer', rows, more, tool: 'users' })
    }
    // each device that can trace
    for (const d of devices) {
      if (source !== 'all' && source !== d.serial) continue
      const list = apps[d.serial]
      if (!list) continue
      const rows = list
        .filter((p) => !q || p.name.toLowerCase().includes(q))
        .sort((a, b) => Number(b.running) - Number(a.running) || a.name.localeCompare(b.name))
        .map<Row>((p) => ({ key: d.serial + ':' + p.name, group: d.serial, title: p.name, detail: `UID ${p.uid}`, tag: p.running ? 'running' : p.system ? 'system' : undefined, choice: { kind: 'app', serial: d.serial, model: d.model || d.serial, pkg: p }, mono: true, img: { serial: d.serial, pkg: p.name } }))
      const [shown, more] = cap(d.serial, rows)
      out.push({ id: d.serial, title: d.model || d.serial, rows: shown, more, tool: 'system' })
    }
    return out
  })

  const flat = $derived(groups.flatMap((g) => g.rows))
  $effect(() => {
    q
    source
    cursor = 0
  })
  $effect(() => {
    if (cursor >= flat.length) cursor = Math.max(0, flat.length - 1)
  })

  function pick(row: Row | undefined) {
    if (row?.choice) choice = row.choice
  }

  async function onkey(e: KeyboardEvent) {
    if (choice) return
    const t = e.target as HTMLElement
    if (e.key === '/' || ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k')) {
      if (t !== input) {
        e.preventDefault()
        input?.focus()
        input?.select()
      }
      return
    }
    if (t.tagName === 'INPUT' && t !== input) return
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault()
      const step = e.key === 'ArrowDown' ? 1 : -1
      cursor = Math.min(flat.length - 1, Math.max(0, cursor + step))
      await tick()
      document.querySelector('.row.cur')?.scrollIntoView({ block: 'nearest' })
    } else if (e.key === 'Enter' && t.tagName !== 'BUTTON') {
      e.preventDefault()
      pick(flat[cursor])
    } else if (e.key === 'Escape' && query) {
      query = ''
    }
  }

  function drop(r: Recent, e: MouseEvent) {
    e.stopPropagation()
    forget(r)
    recent = recents()
  }

  function back() {
    choice = null
    recent = recents()
    tick().then(() => input?.focus())
  }

  const whereOf = (c: Choice) => {
    if (c.kind !== 'app') return 'this computer'
    const i = infos[c.serial]
    return i && i !== 'checking' ? `${c.model} · Android ${i.android}` : c.model
  }
  const blockerOf = (c: Choice) => {
    if (c.kind !== 'app') {
      const s = sources.find((x) => x.id === 'local')
      return !pf ? 'Checking this computer…' : s?.state === 'ok' ? '' : 'This computer cannot trace.'
    }
    return canTrace(infos[c.serial]) ? '' : 'This device cannot trace.'
  }
  const checks = $derived(sources.find((s) => s.id === checksOf))
  const empty = $derived(!flat.length)
</script>

<svelte:window onkeydown={onkey} />

{#if choice}
  {#key choice.kind === 'app' ? choice.serial + choice.pkg.name : choice.kind === 'proc' ? 'p' + choice.proc.pid : 'prog'}
    <TraceSetup choice={choice} where={whereOf(choice)} blocker={blockerOf(choice)} onback={back} />
  {/key}
{:else}
  <div class="launch">
    <h1>What do you want to trace?</h1>

    <div class="sources" role="group" aria-label="Where">
      <button class="src" class:on={source === 'all'} onclick={() => (source = 'all')}>All</button>
      {#each sources as s (s.id)}
        <span class="src-wrap">
          <button class="src" class:on={source === s.id} onclick={() => (source = source === s.id ? 'all' : s.id)} title={s.detail}>
            <i class="st {s.state}"></i>
            {s.name}
            <span class="muted">{s.state === 'ok' ? s.detail : ''}</span>
          </button>
          {#if s.state !== 'ok'}
            <button class="link why" onclick={() => (checksOf = checksOf === s.id ? null : s.id)}>{s.detail}</button>
          {/if}
        </span>
      {/each}
      {#if !local && !devices.length}
        <span class="muted hint">{devErr || 'No Android device: connect one with USB debugging, or start an emulator.'}</span>
      {/if}
    </div>

    {#if checks}
      <div class="checks">
        <div class="checks-head"><b>{checks.name}</b><button class="ghost" onclick={() => (checksOf = null)}>Close</button></div>
        {#if checks.id === 'local' && pf?.elevation.mode === 'none'}
          <p class="small">pkexec is not installed, so the app cannot get administrator rights. Install polkit, or run from a terminal: <code class="selectable">{pf.elevation.manual}</code></p>
        {/if}
        {#each checks.items ?? [] as it}
          <div class="check"><span class="tag {it.status}">{it.status}</span><b>{it.name}</b><span class="muted selectable">{it.detail}</span></div>
        {:else}
          <p class="muted small selectable">{checks.detail}</p>
        {/each}
      </div>
    {/if}

    <div class="search">
      <svg viewBox="0 0 16 16" aria-hidden="true"><circle cx="7" cy="7" r="4.5" /><path d="m10.5 10.5 3 3" /></svg>
      <input
        bind:this={input}
        type="search"
        placeholder={local ? 'Search processes and apps, or type a program path' : 'Search apps'}
        bind:value={query}
        aria-label="Search targets"
        spellcheck="false"
      />
      <kbd>/</kbd>
    </div>

    <div class="results" role="listbox" aria-label="Targets">
      {#if procErr}<p class="banner fail small">{procErr}</p>{/if}
      {#each groups as g (g.id)}
        <div class="group">
          <div class="ghead">
            <span>{g.title}</span>
            {#if g.tool === 'users'}
              <label class="toggle"><input type="checkbox" class="switch" bind:checked={allUsers} /> All users</label>
            {:else if g.tool === 'system'}
              <label class="toggle"><input type="checkbox" class="switch" bind:checked={withSystem} onchange={reloadApps} /> System apps</label>
            {/if}
          </div>
          {#each g.rows as r (r.key)}
            {@const i = flat.indexOf(r)}
            <div
              class="row"
              class:cur={i === cursor}
              class:off={!r.choice}
              role="option"
              tabindex="-1"
              aria-selected={i === cursor}
              aria-disabled={!r.choice}
              onmousemove={() => (cursor = i)}
              onclick={() => pick(r)}
              onkeydown={() => {}}
            >
              <AppIcon
                src={!r.img ? '' : 'file' in r.img ? fileIcon(r.img.file) : appIcon(r.img.serial, r.img.pkg)}
                name={r.title}
                fallback={r.img && !('file' in r.img) ? 'letter' : 'program'}
              />
              <span class="name" class:mono={r.mono}>{r.title}</span>
              <span class="detail">{r.detail}</span>
              {#if r.tag}<span class="tag" class:ok={r.tag === 'running'}>{r.tag}</span>{/if}
              {#if r.recent}
                <button class="ghost x" title="Forget" aria-label="Forget this target" onclick={(e) => drop(r.recent!, e)}>×</button>
              {/if}
            </div>
          {/each}
          {#if g.more}
            <button class="link showall" onclick={() => (expanded[g.id] = true)}>Show {g.more} more</button>
          {/if}
        </div>
      {/each}
      {#if empty}
        <div class="empty">
          {#if q}Nothing matches “{query}”.{:else if !local && !devices.length}Waiting for a device…{:else}Loading…{/if}
        </div>
      {/if}
    </div>

    <p class="keys"><kbd>↑</kbd><kbd>↓</kbd> move <kbd>↵</kbd> choose <kbd>Esc</kbd> clear</p>
  </div>
{/if}

<style>
  .launch { width: min(760px, 100%); margin: 0 auto; display: flex; flex-direction: column; gap: 16px; padding: clamp(24px, 8vh, 72px) 24px 20px; min-height: 0; flex: 1; }
  h1 { font-size: var(--t-display); letter-spacing: -0.035em; line-height: 1.05; }
  .sources { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; }
  .src-wrap { display: inline-flex; align-items: center; gap: 6px; }
  .src { display: inline-flex; align-items: center; gap: 7px; border-radius: 999px; padding: 5px 12px; background: transparent; border: 1px solid var(--line); color: var(--ink-2); font-weight: 500; }
  .src .muted { font-weight: 400; }
  .src.on { background: var(--ink); border-color: var(--ink); color: var(--bg); }
  .src.on .muted { color: inherit; opacity: 0.6; }
  .st { width: 7px; height: 7px; border-radius: 50%; background: var(--ink-3); }
  .st.ok { background: var(--ok); }
  .st.fail { background: var(--fail); }
  .st.wait { background: var(--warn); }
  .why { font-size: var(--t-sm); color: var(--ink-3); }
  .hint { font-size: var(--t-sm); }
  .checks { display: flex; flex-direction: column; gap: 6px; padding: 12px 14px; background: var(--surface); border: 1px solid var(--line); border-radius: var(--radius); }
  .checks-head { display: flex; align-items: center; justify-content: space-between; }
  .check { display: grid; grid-template-columns: 52px 120px minmax(0, 1fr); gap: 10px; align-items: baseline; font-size: var(--t-sm); }
  .check .tag { justify-self: start; }
  .search { position: relative; display: flex; align-items: center; }
  .search svg { position: absolute; left: 16px; width: 16px; height: 16px; fill: none; stroke: var(--ink-3); stroke-width: 1.5; stroke-linecap: round; pointer-events: none; }
  .search input { flex: 1; font-size: 16px; padding: 14px 44px 14px 44px; border-radius: var(--radius); background: var(--surface); border-color: var(--line-strong); }
  .search kbd { position: absolute; right: 14px; }
  kbd { font: 500 10.5px var(--mono); color: var(--ink-3); border: 1px solid var(--line); border-radius: 5px; padding: 1px 5px; }
  .results { flex: 1; min-height: 140px; overflow: auto; display: flex; flex-direction: column; gap: 14px; margin: 0 -8px; padding: 0 8px; }
  .ghead { display: flex; align-items: center; justify-content: space-between; padding: 0 10px 6px; font-size: var(--t-sm); color: var(--ink-3); font-weight: 500; }
  .toggle { display: inline-flex; align-items: center; gap: 7px; cursor: pointer; }
  .toggle .switch { transform: scale(0.85); }
  .row { display: grid; grid-template-columns: 28px minmax(0, max-content) minmax(0, 1fr) auto auto; align-items: center; gap: 12px; padding: 8px 10px; border-radius: var(--radius-sm); cursor: pointer; }
  .row.cur { background: var(--surface-2); }
  .row.off { cursor: default; opacity: 0.5; }
  .name { font-weight: 550; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .name.mono { font-weight: 450; }
  .detail { color: var(--ink-3); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; font-size: var(--t-sm); }
  .x { padding: 0 6px; font-size: 15px; line-height: 1; color: var(--ink-3); visibility: hidden; }
  .row:hover .x { visibility: visible; }
  .showall { margin: 4px 10px 0; font-size: var(--t-sm); }
  .banner { margin: 0; padding: 8px 12px; border-radius: var(--radius-sm); background: var(--fail-soft); }
  .keys { margin: 0; display: flex; gap: 6px; align-items: center; justify-content: center; color: var(--ink-3); font-size: var(--t-sm); }
  .keys kbd + kbd { margin-left: -2px; }
  .keys kbd:not(:first-child) { margin-left: 8px; }
  .keys kbd:nth-child(2) { margin-left: 0; }
</style>
