import { describe, expect, it } from 'vitest'
import { addHttp, bodyView, bytesLabel, curlOf, splitUrl, statusClass, type HttpExchange } from './http'
import type { HttpMessageEvent } from './types'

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
})
