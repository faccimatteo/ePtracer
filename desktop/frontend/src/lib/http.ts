// -H: requests and responses, paired into exchanges, and their bodies made
// readable.
import { basename } from './format'
import type { Frame, HttpMessageEvent, StackEvent } from './types'

export interface HttpExchange {
  id: number // the request's id (or the response's, for a lone response)
  ts: number
  req?: HttpMessageEvent
  res?: HttpMessageEvent
  pid: number
  comm: string
  proto: string
  tls: boolean
  method: string
  host: string
  path: string
}

/** host and path of a request: the URL when absolute, else Host and the peer */
export function splitUrl(m: HttpMessageEvent): { host: string; path: string } {
  const url = m.url ?? ''
  const abs = /^[a-z]+:\/\/([^/]+)(.*)$/i.exec(url)
  if (abs) return { host: abs[1], path: abs[2] || '/' }
  const host =
    header(m, 'host') ?? header(m, ':authority') ?? (m.peer ? `${m.peer.ip.replace(/^::ffff:/, '')}:${m.peer.port}` : '')
  return { host, path: url || '/' }
}

export function header(m: HttpMessageEvent | undefined, name: string): string | undefined {
  const n = name.toLowerCase()
  return m?.headers?.find(([k]) => k.toLowerCase() === n)?.[1]
}

/**
 * Adds a message to the exchanges (keyed by request id). A response finds its
 * request by reply_to; one that comes without (a request never seen) stands
 * alone. Returns the exchange touched.
 */
export function addHttp(byId: Map<number, HttpExchange>, m: HttpMessageEvent): HttpExchange {
  if (m.kind === 'response' && m.reply_to != null && byId.has(m.reply_to)) {
    const x = byId.get(m.reply_to)!
    x.res = m
    return x
  }
  const req = m.kind === 'request' ? m : undefined
  const { host, path } = req ? splitUrl(req) : { host: m.peer ? m.peer.ip.replace(/^::ffff:/, '') : '', path: '' }
  const x: HttpExchange = {
    id: m.id,
    ts: m.ts,
    req,
    res: m.kind === 'response' ? m : undefined,
    pid: m.pid,
    comm: m.comm,
    proto: m.proto,
    tls: m.source === 'tls',
    method: req?.method ?? '',
    host,
    path,
  }
  byId.set(m.id, x)
  return x
}

/** bytes of a base64 body */
export function bodyBytes(b64: string | undefined): Uint8Array {
  if (!b64) return new Uint8Array()
  const bin = atob(b64)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}

export type BodyView = { kind: 'empty' } | { kind: 'text' | 'json'; text: string } | { kind: 'binary'; hex: string }

/** a body as text (JSON pretty-printed) when it is text, else a hex dump */
export function bodyView(m: HttpMessageEvent | undefined, maxHex = 4096): BodyView {
  const bytes = bodyBytes(m?.body)
  if (!bytes.length) return { kind: 'empty' }
  let text: string | null = null
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(bytes)
  } catch {}
  // control characters other than whitespace: not text
  if (text !== null && !/[\x00-\x08\x0e-\x1f]/.test(text)) {
    const t = text.trim()
    if (/^[[{]/.test(t)) {
      try {
        return { kind: 'json', text: JSON.stringify(JSON.parse(t), null, 2) }
      } catch {}
    }
    return { kind: 'text', text }
  }
  return { kind: 'binary', hex: hexDump(bytes.subarray(0, maxHex)) }
}

export function hexDump(b: Uint8Array): string {
  const lines: string[] = []
  for (let o = 0; o < b.length; o += 16) {
    const row = b.subarray(o, o + 16)
    const hex = [...row].map((x) => x.toString(16).padStart(2, '0')).join(' ')
    const asc = [...row].map((x) => (x >= 32 && x < 127 ? String.fromCharCode(x) : '.')).join('')
    lines.push(`${o.toString(16).padStart(6, '0')}  ${hex.padEnd(47)}  ${asc}`)
  }
  return lines.join('\n')
}

/** a size in bytes, short */
export function bytesLabel(n: number | undefined): string {
  if (n == null) return ''
  if (n < 1024) return `${n} B`
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(n < 10240 ? 1 : 0)} KB`
  return `${(n / 1024 / 1024).toFixed(1)} MB`
}

/** a status for the eye: 2xx ok, 3xx info, 4xx warn, 5xx fail */
export function statusClass(s: number | undefined): string {
  if (!s) return 'pending'
  if (s < 300) return 'ok'
  if (s < 400) return 'info'
  if (s < 500) return 'warn'
  return 'fail'
}

const sq = (s: string) => `'${s.replace(/'/g, `'\\''`)}'`

/** a request as a curl command line, to replay it (text bodies only) */
export function curlOf(x: HttpExchange): string {
  const m = x.req
  if (!m) return ''
  const scheme = x.tls ? 'https' : 'http'
  const url = /^[a-z]+:\/\//i.test(m.url ?? '') ? m.url! : `${scheme}://${x.host}${x.path}`
  const parts = ['curl', '-X', m.method ?? 'GET', sq(url)]
  for (const [k, v] of m.headers ?? []) {
    // set by curl itself, or HTTP/2 pseudo-headers
    if (/^(host|content-length|connection|:)/i.test(k)) continue
    parts.push('-H', sq(`${k}: ${v}`))
  }
  const b = bodyView(m)
  if (b.kind === 'text' || b.kind === 'json') parts.push('--data-raw', sq(b.kind === 'json' ? JSON.stringify(JSON.parse(b.text)) : b.text))
  else if (b.kind === 'binary') parts.push('# binary body left out')
  return parts.join(' ')
}

// What a request goes through on its way out, whoever sent it: the TLS
// library, HTTP client libraries, the C library and the language runtime.
const PLUMBING_FILE = [
  /^lib(ssl|crypto|boringssl|gnutls|nss3|ssl3|nspr4|mbedtls|wolfssl|nghttp2|curl)([-_.].*)?$/,
  /^lib(javacrypto|conscrypt|cronet|stable_cronet|monochrome)/,
  /^lib(c|pthread|dl|m)([-.].*)?\.so/,
  /^ld-/,
  /^libart/,
  /^boot[^/]*\.(oat|odex)$/,
]
const PLUMBING_SYM = /^(crypto\/tls|net\/http|net\.|bufio\.|internal\/poll|runtime\.|syscall\.|SSL_|ssl3?_|BIO_|bssl::)/

/** a frame in code every request goes through, not the code that sent it */
export function isPlumbing(f: Frame): boolean {
  if (f.module && PLUMBING_FILE.some((re) => re.test(basename(f.module!)))) return true
  return !!f.sym && PLUMBING_SYM.test(f.sym)
}

export interface RequestOrigin {
  name: string // the function, or the file when the frame has no symbol
  file?: string // the file it is in (basename)
  index: number // its position in the stack, innermost first
}

/**
 * Where a request came from: the innermost frame of its stack that is not
 * plumbing (TLS, HTTP client, libc, runtime), and has a file or a name. Code
 * with neither (JIT code, anonymous memory) is skipped: it would name nothing.
 */
export function requestOrigin(st: StackEvent | undefined): RequestOrigin | null {
  const frames = st?.user ?? []
  for (let i = 0; i < frames.length; i++) {
    const f = frames[i]
    if (isPlumbing(f) || (!f.sym && !f.module)) continue
    const file = f.module ? basename(f.module) : undefined
    return { name: f.sym ?? file!, file, index: i }
  }
  return null
}

/** the key of the stack of a request, as session.httpStacks holds it */
export function requestStackKey(m: HttpMessageEvent | undefined): string | null {
  return m?.stack_ts ? `${m.pid}:${m.stack_ts}` : null
}
