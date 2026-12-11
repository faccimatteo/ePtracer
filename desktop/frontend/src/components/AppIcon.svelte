<script lang="ts">
  // An application's icon, or its initial on a colour of its own while the
  // icon loads or when there is none.
  let {
    src = '',
    name,
    size = 28,
    fallback = 'letter',
  }: {
    src?: string
    name: string
    size?: number
    /** letter: an app's initial; program: a neutral tile for what is no app */
    fallback?: 'letter' | 'program'
  } = $props()

  let broken = $state(false)
  $effect(() => {
    src
    broken = false
  })

  // the last part of a package or path names the app: com.example.notes -> N
  const label = $derived.by(() => {
    const parts = name.split(/[./\s]/).filter((p) => p && !/^(com|org|net|io|app|android|www)$/i.test(p))
    const word = parts[parts.length > 1 && /^[a-z]{1,3}$/.test(parts[0]) ? 1 : 0] ?? name
    return (word.match(/[A-Za-z0-9]/)?.[0] ?? '?').toUpperCase()
  })
  const hue = $derived.by(() => {
    let h = 0
    for (const c of name) h = (h * 31 + c.charCodeAt(0)) >>> 0
    return h % 360
  })
</script>

{#if src && !broken}
  <img class="icon" {src} alt="" width={size} height={size} style:--s="{size}px" onerror={() => (broken = true)} draggable="false" />
{:else if fallback === 'program'}
  <span class="icon program" style:--s="{size}px" aria-hidden="true">
    <svg viewBox="0 0 16 16"><path d="m4.5 5.5 2.5 2.5-2.5 2.5M8.5 10.5h3" /></svg>
  </span>
{:else}
  <span class="icon letter" style:--s="{size}px" style:--h={hue} aria-hidden="true">{label}</span>
{/if}

<style>
  .icon { width: var(--s); height: var(--s); flex: none; border-radius: calc(var(--s) * 0.24); object-fit: contain; }
  img.icon { border-radius: calc(var(--s) * 0.2); }
  .program { display: inline-grid; place-items: center; background: var(--surface-2); border: 1px solid var(--line); box-sizing: border-box; }
  .program svg { width: 60%; height: 60%; fill: none; stroke: var(--ink-3); stroke-width: 1.4; stroke-linecap: round; stroke-linejoin: round; }
  .letter {
    display: inline-grid;
    place-items: center;
    font-size: calc(var(--s) * 0.46);
    font-weight: 600;
    letter-spacing: 0;
    color: hsl(var(--h) 70% 92%);
    background: hsl(var(--h) 38% 34%);
  }
</style>
