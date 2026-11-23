<script lang="ts">
  import { backend } from '../lib/backend'
  import { num } from '../lib/format'
  import { session } from '../lib/session.svelte'
  import SyscallView from './SyscallView.svelte'
  import StackView from './StackView.svelte'
  import ProcessView from './ProcessView.svelte'
  import LogView from './LogView.svelte'

  type Tab = 'syscalls' | 'stacks' | 'processes' | 'log'
  let tab = $state<Tab>(session.options?.syscalls ? 'syscalls' : 'stacks')

  const counts = $derived.by(() => {
    session.version
    return {
      syscalls: session.syscalls.length + session.syscallDropped,
      stacks: session.stackTotal,
      processes: session.procs.size,
      log: session.logs.length,
      total: session.total,
    }
  })

  const targetLabel = $derived.by(() => {
    const o = session.options
    if (!o) return ''
    return o.target === 'pid' ? `PID ${o.pid}` : [o.program, ...o.args].join(' ')
  })

  const endText = $derived.by(() => {
    const e = session.end
    if (!e) return ''
    switch (e.reason) {
      case 'stopped':
        return 'Tracing stopped.'
      case 'auth_dismissed':
        return 'The administrator password was not given: nothing was traced.'
      case 'not_authorized':
        return 'This user is not allowed to run ePtracer as administrator.'
      case 'start_failed':
        return 'ePtracer could not start tracing.'
      case 'exited':
        switch (e.stopReason) {
          case 'nothing_to_trace':
            return 'The target is gone: nothing left to trace.'
          case 'error':
            return 'ePtracer stopped on an error.'
          default:
            return `ePtracer stopped (${e.stopReason ?? 'exit code ' + e.exitCode}).`
        }
    }
  })
  const endBad = $derived(
    !!session.end && session.end.reason !== 'stopped' && session.end.stopReason !== 'nothing_to_trace',
  )
  const lastError = $derived.by(() => {
    session.version
    for (let i = session.logs.length - 1; i >= 0; i--)
      if (session.logs[i].level === 'error') return session.logs[i].msg
    return ''
  })

  let copied = $state(false)
  async function copyCommand() {
    await backend.copy(session.command.join(' '))
    copied = true
    setTimeout(() => (copied = false), 1200)
  }
</script>

<div class="view">
  <div class="bar">
    <span class="pill {session.status}">
      {#if session.status === 'authorizing'}waiting for password
      {:else if session.status === 'running'}● tracing
      {:else if session.status === 'stopping'}stopping…
      {:else}ended{/if}
    </span>
    <span class="target mono selectable" title={targetLabel}>{targetLabel}</span>
    <span class="muted small">{num(counts.total)} events</span>
    <div class="spacer"></div>
    {#if session.command.length}
      <button class="ghost" onclick={copyCommand} title={session.command.join(' ')}>
        {copied ? 'copied' : 'copy command'}
      </button>
    {/if}
    {#if session.status === 'ended'}
      <button class="primary" onclick={() => session.close()}>New session</button>
    {:else}
      <button class="danger" disabled={session.status === 'stopping'} onclick={() => session.stop()}>Stop</button>
    {/if}
  </div>

  {#if session.status === 'authorizing'}
    <div class="notice">Confirm with your password in the system dialog to start tracing.</div>
  {/if}
  {#if session.end}
    <div class="notice" class:bad={endBad}>
      {endText}
      {#if endBad && (lastError || session.end.message || session.end.stderr)}
        <pre class="selectable">{lastError || session.end.message}{session.end.stderr ? '\n' + session.end.stderr : ''}</pre>
      {/if}
    </div>
  {/if}

  <div class="tabs">
    {#if session.options?.syscalls}
      <button class:active={tab === 'syscalls'} onclick={() => (tab = 'syscalls')}>System calls<span class="count">{num(counts.syscalls)}</span></button>
    {/if}
    {#if session.options?.stacks}
      <button class:active={tab === 'stacks'} onclick={() => (tab = 'stacks')}>Stack traces<span class="count">{num(counts.stacks)}</span></button>
    {/if}
    <button class:active={tab === 'processes'} onclick={() => (tab = 'processes')}>Processes<span class="count">{counts.processes}</span></button>
    <button class:active={tab === 'log'} onclick={() => (tab = 'log')}>Log<span class="count">{counts.log}</span></button>
  </div>

  <div class="body">
    {#if tab === 'syscalls'}<SyscallView />
    {:else if tab === 'stacks'}<StackView />
    {:else if tab === 'processes'}<ProcessView />
    {:else}<LogView />{/if}
  </div>
</div>

<style>
  .view { display: flex; flex-direction: column; flex: 1; min-height: 0; }
  .bar { display: flex; align-items: center; gap: 12px; padding: 10px 18px; background: var(--panel); border-bottom: 1px solid var(--border); }
  .spacer { flex: 1; }
  .small { font-size: 12.5px; }
  .target { max-width: 50vw; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .pill { font-size: 12px; padding: 2px 10px; border-radius: 999px; background: var(--panel-2); border: 1px solid var(--border); white-space: nowrap; }
  .pill.running { color: var(--ok); border-color: var(--ok); }
  .pill.authorizing, .pill.stopping { color: var(--warn); border-color: var(--warn); }
  button.ghost { background: none; }
  .notice { padding: 8px 18px; background: var(--panel-2); border-bottom: 1px solid var(--border); font-size: 13px; }
  .notice.bad { color: var(--fail); }
  .notice pre { margin: 6px 0 0; font-family: var(--mono); font-size: 12px; white-space: pre-wrap; color: var(--text); max-height: 140px; overflow: auto; }
  .tabs { padding: 0 12px; background: var(--panel); }
  .body { flex: 1; min-height: 0; display: flex; flex-direction: column; }
</style>
