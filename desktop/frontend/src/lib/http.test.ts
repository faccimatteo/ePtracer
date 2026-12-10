import { describe, expect, it } from 'vitest'
import { addHttp, bodyView, bytesLabel, curlOf, isPlumbing, requestOrigin, requestStackKey, splitUrl, statusClass, type HttpExchange } from './http'
import type { Frame, HttpMessageEvent, StackEvent } from './types'

// the shape of real -H events (an Android app's TLS traffic)
const msg = (o: Partial<HttpMessageEvent>): HttpMessageEvent => ({
  v: 1, seq: 1, ts: 1, type: 'http.message', id: 1, conn: 1, kind: 'request', proto: 'http/1.1',
  source: 'tls', pid: 30455, tid: 30534, comm: 'OkHttp', peer: { ip: '::ffff:34.160.81.0', port: 443 },
  headers: [], ...o,
})
const b64 = (s: string) => btoa(s)

describe('http', () => {
  it('pairs a response with its request by reply_to', () => {
    const byId = new Map<number, HttpExchange>()
    addHttp(byId, msg({ id: 1, method: 'POST', url: 'https://api.example.com/v1/login?x=1' }))
    addHttp(byId, msg({ id: 3, method: 'GET', url: '/health', headers: [['Host', 'internal.example']] }))
    addHttp(byId, msg({ id: 2, kind: 'response', reply_to: 1, status: 200 }))
    addHttp(byId, msg({ id: 9, kind: 'response', reply_to: 7, status: 502 })) // its request was not seen
    const xs = [...byId.values()]
    expect(xs.map((x) => [x.id, x.method, x.host, x.path, x.res?.status])).toEqual([
      [1, 'POST', 'api.example.com', '/v1/login?x=1', 200],
      [3, 'GET', 'internal.example', '/health', undefined],
      [9, '', '34.160.81.0', '', 502],
    ])
  })

  it('names the host from the peer when nothing else does', () => {
    expect(splitUrl(msg({ url: '/x' }))).toEqual({ host: '34.160.81.0:443', path: '/x' })
  })

  it('shows bodies as JSON, text or hex', () => {
    expect(bodyView(msg({ body: b64('{"a":[1,2]}') }))).toEqual({ kind: 'json', text: '{\n  "a": [\n    1,\n    2\n  ]\n}' })
    expect(bodyView(msg({ body: b64('hello\n') }))).toEqual({ kind: 'text', text: 'hello\n' })
    const bin = bodyView(msg({ body: b64('\x1f\x8b\x08\x00abc') }))
    expect(bin.kind).toBe('binary')
    expect(bin.kind === 'binary' && bin.hex.startsWith('000000  1f 8b 08 00 61 62 63')).toBe(true)
    expect(bodyView(msg({}))).toEqual({ kind: 'empty' })
  })

  it('labels sizes and statuses', () => {
    expect([bytesLabel(512), bytesLabel(4436), bytesLabel(2_500_000)]).toEqual(['512 B', '4.3 KB', '2.4 MB'])
    expect([statusClass(undefined), statusClass(204), statusClass(304), statusClass(404), statusClass(503)]).toEqual([
      'pending', 'ok', 'info', 'warn', 'fail',
    ])
  })
})

describe('curl', () => {
  it('replays a request, quoting what the shell would read', () => {
    const byId = new Map<number, HttpExchange>()
    const x = addHttp(byId, msg({
      method: 'POST', url: '/v1/login', body: b64(`{"user":"it's me"}`),
      headers: [['Host', 'api.example.com'], ['Content-Type', 'application/json'], ['Content-Length', '18']],
    }))
    expect(curlOf(x)).toBe(
      `curl -X POST 'https://api.example.com/v1/login' -H 'Content-Type: application/json' --data-raw '{"user":"it'\\''s me"}'`,
    )
  })

  it('names the code that sent a request, past TLS, libc and the runtime', () => {
    const st = (user: Frame[]): StackEvent => ({ v: 1, seq: 1, ts: 5, type: 'stack', pid: 7, tid: 8, cpu: 0, kernel: [], user })
    const f = (sym: string | undefined, module: string): Frame => ({ addr: '0x1', sym, module, module_off: sym ? undefined : '0x40' })
    // a native client: libssl, then the program's own function
    const native = st([f('SSL_write', '/usr/lib/libssl.so.3'), f('Curl_ossl_send', '/usr/lib/libcurl.so.4'), f('fetch_quote', '/opt/app/quoter'), f('main', '/opt/app/quoter')])
    expect(requestOrigin(native)).toEqual({ name: 'fetch_quote', file: 'quoter', index: 2 })
    // a Java app: Conscrypt and ART, then the app's compiled code, without symbols
    const java = st([
      f(undefined, '/apex/com.android.conscrypt/lib64/libjavacrypto.so'),
      f(undefined, '/system/framework/arm64/boot-framework.oat'),
      { addr: '0x7a00' }, // JIT code: no file, no name
      f(undefined, '/data/app/~~x==/com.example-y==/oat/arm64/base.odex'),
      f('art_quick_invoke_stub', '/apex/com.android.art/lib64/libart.so'),
    ])
    expect(requestOrigin(java)).toEqual({ name: 'base.odex', file: 'base.odex', index: 3 })
    // Go: the transport's goroutine only
    const go = st([f('crypto/tls.(*Conn).Write', '/bin/srv'), f('net/http.(*persistConn).writeLoop', '/bin/srv'), f('runtime.goexit', '/bin/srv')])
    expect(requestOrigin(go)).toBeNull()
    expect(requestOrigin(undefined)).toBeNull()
    expect(isPlumbing(f(undefined, '/lib/x86_64-linux-gnu/libc.so.6'))).toBe(true)
    expect(isPlumbing(f('sendRequest', '/opt/app/client'))).toBe(false)
  })

  it('keys a request by the stack taken when it was sent', () => {
    expect(requestStackKey(msg({ pid: 7, stack_ts: 1795516080125454701 }))).toBe('7:' + 1795516080125454701)
    expect(requestStackKey(msg({}))).toBeNull()
  })
})
