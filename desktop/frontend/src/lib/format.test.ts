import { describe, expect, it } from 'vitest'
import { frameName, openFlags, prot, stackNames, syscallArgs, UNRESOLVED } from './format'
import type { SyscallEvent } from './types'

describe('stackNames', () => {
  it('keeps a real Android stack readable', () => {
    // a binder thread of a Pixel 7a, innermost first, as the tracer emits it
    const frames = [
      { addr: '0x7a8e10cd68', sym: '__ioctl' },
      { addr: '0x7a870ef84c', sym: 'android::IPCThreadState::joinThreadPool(bool)' },
      { addr: '0x7a870ef70c' },
      { addr: '0x7a8e1555d8', sym: 'android::Thread::_threadLoop(void*)' },
      { addr: '0x7a9359ff40', sym: 'android::AndroidRuntime::javaThreadShell(void*)' },
      { addr: '0x7a8e0b4fc0', sym: '__pthread_start(void*)' },
      { addr: '0x7a8e0a6d64', sym: '__start_thread' },
      { addr: '0x0' },
    ]
    expect(stackNames(frames)).toEqual([
      '__ioctl',
      'android::IPCThreadState::joinThreadPool(bool)',
      UNRESOLVED,
      'android::Thread::_threadLoop(void*)',
      'android::AndroidRuntime::javaThreadShell(void*)',
      '__pthread_start(void*)',
      '__start_thread',
    ])
  })

  it('merges a run of unresolved frames, not separate runs', () => {
    const f = (addr: string, sym?: string) => ({ addr, sym })
    expect(stackNames([f('0x1'), f('0x2'), f('0x3', 'a'), f('0x4'), f('0x5'), f('0x6', 'main')])).toEqual([
      UNRESOLVED,
      'a',
      UNRESOLVED,
      'main',
    ])
  })

  it('names frames without a symbol by their file', () => {
    const frames = [
      { addr: '0x7a01', module: '/apex/com.android.art/lib64/libart.so', module_off: '0x3a1f0' },
      { addr: '0x7a02', module: '/apex/com.android.art/lib64/libart.so', module_off: '0x3a2c4' },
      { addr: '0x7b00', module: '/data/app/~~x/base.apk!/lib/arm64-v8a/libnative.so', module_off: '0x10' },
      { addr: '0x7c00', sym: 'art_quick_invoke_stub', module: '/apex/com.android.art/lib64/libart.so' },
      { addr: '0x7d00' },
    ]
    expect(stackNames(frames)).toEqual(['[libart.so]', '[libnative.so]', 'art_quick_invoke_stub', UNRESOLVED])
    expect(frameName(frames[0])).toBe('libart.so+0x3a1f0')
    expect(frameName(frames[4])).toBe('0x7d00')
  })

  it('drops only a trailing null frame', () => {
    expect(stackNames([{ addr: '0x0' }, { addr: '0x10', sym: 'f' }])).toEqual([UNRESOLVED, 'f'])
    expect(stackNames([{ addr: '0x0' }])).toEqual([])
  })
})

describe('syscall arguments', () => {
  it('decodes open flags', () => {
    expect(openFlags(0)).toBe('O_RDONLY')
    expect(openFlags(0o2000000)).toBe('O_RDONLY|O_CLOEXEC')
    expect(openFlags(577)).toBe('O_WRONLY|O_CREAT|O_TRUNC') // 01|0100|01000
    expect(openFlags(2 | 0o2000)).toBe('O_RDWR|O_APPEND')
  })

  it('decodes protections', () => {
    expect(prot(0)).toBe('PROT_NONE')
    expect(prot(5)).toBe('PROT_READ|PROT_EXEC')
    expect(prot(7)).toBe('PROT_READ|PROT_WRITE|PROT_EXEC')
  })

  it('writes an openat on one line', () => {
    const ev: SyscallEvent = {
      v: 1, seq: 1, ts: 0, type: 'syscall', pid: 1, tid: 1, name: 'openat',
      args: { dfd: -100, filename: '/system/bin', flags: 0o2000000, mode: 0 },
    }
    expect(syscallArgs(ev)).toBe('dfd=AT_FDCWD, filename="/system/bin", flags=O_RDONLY|O_CLOEXEC, mode=0')
  })
})
