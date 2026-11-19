// End-to-end test of HTTP/2 through the proxy sandwich (bench/run_e2e_sandwich.sh).
//
//   node h2 client (real cert verified, keylog) -> sandwich_relay -> Burp-style
//   proxy (HTTP/1.1) -> ePtracer UPSTREAM -> h2 on the app's own TLS session ->
//   node h2 server
//
// Oracle: the real server records every stream it receives. The property is
// the same as for HTTP/1.1 — no request reaches the server more than once —
// now with multiplexed streams, stream resets and trailers.
//
// Usage: node e2e_h2.mjs --relay R --ca CA --cert C --key K --proxy-cert PC --proxy-key PK
import http2 from 'node:http2';
import tls from 'node:tls';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const AUTHORITY = 'api.example.com';
const args = Object.fromEntries(process.argv.slice(2).reduce((a, v, i, all) =>
  (v.startsWith('--') ? a.concat([[v.slice(2), all[i + 1]]]) : a), []));

let FAIL = 0;
const check = (cond, msg) => { console.log((cond ? '  ok   ' : '  FAIL ') + msg); if (!cond) FAIL++; };
const sleep = ms => new Promise(r => setTimeout(r, ms));
const sha = b => crypto.createHash('sha256').update(b).digest('hex');

// ---- the real server --------------------------------------------------------
const RECEIVED = [];
const server = http2.createSecureServer({
  key: fs.readFileSync(args.key), cert: fs.readFileSync(args.cert), allowHTTP1: false,
});
// A server-streaming gRPC call: messages over STREAM_MS, then the trailers.
// STREAM_LOG records when it ended, or that the client went away before.
const STREAM_AT = [0, 1500, 3000], STREAM_MS = 4500;
const STREAM_LOG = {};
function serveStream(stream, p) {
  stream.respond({ ':status': 200, 'content-type': 'application/grpc' }, { waitForTrailers: true });
  const timers = STREAM_AT.map((t, i) => setTimeout(() => {
    if (!stream.closed) stream.write(`msg${i + 1};`);
  }, t));
  timers.push(setTimeout(() => {
    if (stream.closed) return;
    stream.on('wantTrailers', () => stream.sendTrailers({ 'grpc-status': '0' }));
    stream.end();
    STREAM_LOG[p] = { ended: Date.now() };
  }, STREAM_MS));
  stream.on('close', () => {
    if (!STREAM_LOG[p]) STREAM_LOG[p] = { cancelled: Date.now() };
    timers.forEach(clearTimeout);
  });
}

server.on('stream', (stream, h) => {
  RECEIVED.push(`${h[':method']} ${h[':path']}`);
  if (h[':path'].startsWith('/bidi')) {
    // bidirectional stream: an answer for each message, as it comes
    stream.on('error', () => {});
    stream.respond({ ':status': 200, 'content-type': 'application/grpc' }, { waitForTrailers: true });
    stream.on('data', d => { if (!stream.closed) stream.write(`ack:${d}`); });
    stream.on('end', () => {
      stream.on('wantTrailers', () => stream.sendTrailers({ 'grpc-status': '0' }));
      stream.end();
    });
    return;
  }
  if (h[':path'].startsWith('/stream')) {
    stream.on('error', () => {});
    stream.resume();
    stream.on('end', () => serveStream(stream, h[':path']));
    return;
  }
  const chunks = [];
  stream.on('data', c => chunks.push(c));
  stream.on('end', () => {
    const body = Buffer.concat(chunks);
    const info = JSON.stringify({ path: h[':path'], ua: h['user-agent'] || '',
                                  cookie: h.cookie || '', len: body.length, sha: sha(body) });
    if (h[':path'] === '/rst') {
      stream.close(http2.constants.NGHTTP2_INTERNAL_ERROR);   // reset, no answer
      return;
    }
    if (h[':path'] === '/goaway') {
      // answered, then the server closes the connection to new streams
      stream.respond({ ':status': 200 });
      stream.end(info);
      stream.session.goaway(http2.constants.NGHTTP2_NO_ERROR, stream.id);
      return;
    }
    if (h[':path'] === '/trailers') {
      stream.respond({ ':status': 200, 'content-type': 'application/grpc' },
                     { waitForTrailers: true });
      stream.on('wantTrailers', () => stream.sendTrailers({ 'grpc-status': '0', 'grpc-message': 'ok' }));
      stream.end(info);
      return;
    }
    stream.respond({ ':status': 200, 'x-token': 'SERVER_TOKEN' });
    stream.end(info);
  });
  stream.on('error', () => {});
});
await new Promise(r => server.listen(0, '127.0.0.1', r));
const SERVER_PORT = server.address().port;

// ---- processes --------------------------------------------------------------
function freePort() {
  return new Promise(r => { const s = tls.createServer(); s.listen(0, '127.0.0.1', () => {
    const p = s.address().port; s.close(() => r(p)); }); });
}

function start(cmd, argv) {
  return new Promise((resolve, reject) => {
    const p = spawn(cmd, argv, { stdio: ['ignore', 'pipe', 'pipe'] });
    let err = '', out = '';
    p.stderr.on('data', d => { err += d; });
    p.stdout.on('data', d => {
      out += d;
      const m = out.match(/^PORT (\d+)/m);
      if (m && !p.port) { p.port = +m[1]; resolve(p); }
    });
    p.on('exit', () => { if (!p.port) reject(new Error(`${cmd}: ${err}`)); });
    p.logs = () => err;
  });
}

function stop(p) {
  return new Promise(r => { p.on('exit', () => r(p.logs())); p.kill('SIGTERM');
                            setTimeout(() => p.kill('SIGKILL'), 5000); });
}

// ---- the app ---------------------------------------------------------------
function connect(port, keylog) {
  const client = http2.connect(`https://${AUTHORITY}`, {
    createConnection: () => {
      const s = tls.connect({ host: '127.0.0.1', port, servername: AUTHORITY,
                              ca: fs.readFileSync(args.ca), ALPNProtocols: ['h2'] });
      s.on('keylog', line => fs.appendFileSync(keylog, line));
      return s;
    },
  });
  client.on('error', () => {});
  return client;
}

function request(client, reqPath, { method = 'GET', body = null, headers = {} } = {}) {
  return new Promise(resolve => {
    const req = client.request({ ':method': method, ':path': reqPath, 'user-agent': 'test-client',
                                 ...headers }, { endStream: !body });
    const res = { status: 0, headers: {}, body: Buffer.alloc(0), trailers: null, error: null, req };
    req.on('response', h => { res.status = h[':status']; res.headers = h; });
    req.on('trailers', t => { res.trailers = t; });
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => { res.body = Buffer.concat(chunks); resolve(res); });
    req.on('error', e => { res.error = e; resolve(res); });
    req.on('close', () => resolve(res));
    if (body) req.end(body);
  });
}

// ---- scenarios -------------------------------------------------------------
async function scenario(name, { mockExtra = [], expect, run, asserts, sameTwice = false }) {
  console.log(`[${name}]`);
  const keylog = path.join(os.tmpdir(), `eptracer-h2-keylog-${process.pid}-${Date.now()}`);
  fs.writeFileSync(keylog, '');
  const mockPort = await freePort(), bridgePort = await freePort();
  const mock = await start('python3', [path.join(HERE, 'burp_style_proxy.py'), '--port', String(mockPort),
    '--cert', args['proxy-cert'], '--key', args['proxy-key'],
    '--upstream', `127.0.0.1:${bridgePort}`, ...mockExtra]);
  const relay = await start(args.relay, ['--upstream', String(SERVER_PORT), '--keylog', keylog,
    '--proxy-port', String(mockPort), '--bridge-port', String(bridgePort)]);

  RECEIVED.length = 0;
  const client = connect(relay.port, keylog);
  let result, err = null;
  try {
    result = await run(client);
  } catch (e) {
    err = e;
  }
  const alpn = client.alpnProtocol;
  client.close();
  await sleep(300);
  const relayLog = await stop(relay), mockLog = await stop(mock);
  fs.rmSync(keylog, { force: true });

  check(alpn === 'h2', `app negotiated h2 with the real server (${alpn})`);
  const counts = {};
  for (const r of RECEIVED) counts[r] = (counts[r] || 0) + 1;
  if (!sameTwice)
    check(Object.values(counts).every(c => c <= 1),
          `no request reached the server more than once (${JSON.stringify(counts)})`);
  check(JSON.stringify([...RECEIVED].sort()) === JSON.stringify([...expect].sort()),
        `server received exactly ${JSON.stringify(expect)}`);
  if (err) check(false, `client error: ${err.message}`);
  else asserts(result, relayLog, mockLog);
  const stats = relayLog.split('\n').filter(l => l.startsWith('[stats]')).pop();
  if (stats) console.log('       ' + stats);
}

const viaProxy = r => r && r.headers && r.headers['x-burp-mock'] === 'forwarded';

await scenario('h2-single', {
  expect: ['GET /one'],
  run: c => request(c, '/one'),
  asserts: r => {
    check(r.status === 200, `status 200 (${r.status})`);
    check(viaProxy(r), 'went through the proxy');
    check(JSON.parse(r.body).path === '/one', 'body is the server answer');
  },
});

await scenario('h2-concurrent', {
  expect: ['GET /c1', 'GET /c2', 'GET /c3', 'GET /c4', 'GET /c5'],
  run: c => Promise.all(['/c1', '/c2', '/c3', '/c4', '/c5'].map(p => request(c, p))),
  asserts: rs => {
    check(rs.every(r => r.status === 200 && viaProxy(r)), 'five multiplexed streams answered via the proxy');
    check(rs.every((r, i) => JSON.parse(r.body).path === `/c${i + 1}`),
          'each stream got its own answer (routed by stream id)');
  },
});

const big = crypto.randomBytes(200 * 1024);
await scenario('h2-proxy-closes-after-each-answer', {
  mockExtra: ['--close-after-response'],
  expect: ['GET /k1', 'GET /k2', 'GET /k3', 'GET /k4', 'GET /k5'],
  run: c => Promise.all(['/k1', '/k2', '/k3', '/k4', '/k5'].map(p => request(c, p))),
  asserts: (rs, rl) => {
    check(rs.every(r => r.status === 200 && viaProxy(r)), 'five streams answered across proxy reconnects');
    check(!rl.split('\n').some(l => l.includes('[bridge]') && l.includes('dropped')), 'nothing marked dropped');
  },
});

await scenario('h2-post-body-cookies', {
  expect: ['POST /upload'],
  run: c => request(c, '/upload', { method: 'POST', body: big,
                                    headers: { cookie: ['a=1', 'b=2'] } }),
  asserts: r => {
    const info = JSON.parse(r.body);
    check(info.len === big.length && info.sha === sha(big), '200 KB body delivered intact');
    check(info.cookie === 'a=1; b=2', `split cookies joined (${info.cookie})`);
  },
});

await scenario('h2-edit-request-response', {
  mockExtra: ['--replace', 'test-client', '--replace-to', 'EDITED-IN-PROXY',
              '--replace-resp', 'SERVER_TOKEN=EDITED_BY_PROXY'],
  expect: ['GET /edit'],
  run: c => request(c, '/edit'),
  asserts: r => {
    check(JSON.parse(r.body).ua === 'EDITED-IN-PROXY', 'server got the edited request');
    check(r.headers['x-token'] === 'EDITED_BY_PROXY', 'app got the edited response');
  },
});

await scenario('h2-replay', {
  mockExtra: ['--repeat-path', '/replay'],
  expect: ['GET /replay'],
  run: c => request(c, '/replay'),
  asserts: (r, rl, ml) => {
    check(r.status === 200, 'first copy answered');
    check(ml.includes('REPEAT 409'), 'second copy refused (409), never delivered');
  },
});

await scenario('h2-drop', {
  mockExtra: ['--drop-path', '/drop'],
  expect: ['GET /kept'],
  run: c => Promise.all([request(c, '/drop'), request(c, '/kept')]),
  asserts: ([d, k], rl) => {
    check(d.status === 403, `dropped stream answered by the proxy (${d.status})`);
    check(k.status === 200 && viaProxy(k), 'the other stream unaffected');
    check(rl.includes('dropped: the proxy answered the app itself'), 'marked DROPPED');
  },
});

// the server resets a delivered stream: the app gets that reset, not a 502
await scenario('h2-server-resets-stream', {
  expect: ['GET /rst', 'GET /ok'],
  run: async c => {
    const r = await request(c, '/rst');
    return [r, await request(c, '/ok')];
  },
  asserts: ([r, ok], rl) => {
    check(r.status !== 502 && r.error && /INTERNAL_ERROR/.test(r.error.message),
          `the app got the server's RST_STREAM (${r.status} ${r.error && r.error.message})`);
    check(ok.status === 200, 'the connection still serves the next stream');
    check(rl.includes('the server reset its stream (INTERNAL_ERROR)'), 'logged with its code');
  },
});

// the server sends GOAWAY while the proxy holds a request: that one is never
// sent, the app gets REFUSED_STREAM (safe to retry) and the GOAWAY itself
await scenario('h2-server-goaway-while-in-proxy', {
  mockExtra: ['--delay-path', '/held:1.0'],
  expect: ['GET /goaway'],
  run: async c => {
    let goaway = false;
    c.on('goaway', () => { goaway = true; });
    const held = request(c, '/held');
    await sleep(100);
    const g = await request(c, '/goaway');
    const h = await held;
    return { g, h, goaway: () => goaway };
  },
  asserts: ({ g, h, goaway }, rl, ml) => {
    check(g.status === 200, 'the stream before the GOAWAY answered');
    check(goaway(), 'the app got the GOAWAY');
    check(h.status !== 502 && h.error && /REFUSED_STREAM/.test(h.error.message),
          `the held one: REFUSED_STREAM, not a 502 (${h.status} ${h.error && h.error.message})`);
    check(rl.includes('not delivered: the server is closing this connection'), 'never sent');
    check(ml.includes('DELAYED 503'), 'the proxy was told why (503)');
  },
});

// the app gives up on a request and sends the very same one again (search
// suggestions as one types): the proxy forwards the abandoned copy first, it is
// delivered as the live twin, and the twin gets that answer, not a 409
await scenario('h2-abandoned-twin', {
  mockExtra: ['--delay-path', '/twin:1.0'],
  expect: ['POST /twin'],
  run: async c => {
    const body = Buffer.from('same-query');
    const a = c.request({ ':method': 'POST', ':path': '/twin', 'user-agent': 'test-client' });
    a.on('error', () => {});
    a.end(body);
    await sleep(300);
    a.close(http2.constants.NGHTTP2_CANCEL);
    await sleep(50);
    return request(c, '/twin', { method: 'POST', body });
  },
  asserts: (r, rl, ml) => {
    check(r.status === 200 && viaProxy(r), `the app got the server's answer (${r.status})`);
    check(JSON.parse(r.body).path === '/twin', 'its body is the server answer');
    check(rl.includes('asked for again by the app'), 'the copy still in the proxy served it');
    check((ml.match(/HOLDING \/twin/g) || []).length === 1, 'the proxy saw it once');
    check(!/ 40[9]|DELAYED 410/.test(ml), 'nothing refused');
  },
});

// the same, but the app gives up at once, while the copy is still on its way
// to the proxy: the request sent again is served by that copy all the same
await scenario('h2-abandoned-on-its-way-twin', {
  mockExtra: ['--delay-path', '/twin2:0.5'],
  expect: ['POST /twin2'],
  run: async c => {
    const body = Buffer.from('same-query-2');
    const a = c.request({ ':method': 'POST', ':path': '/twin2', 'user-agent': 'test-client' });
    a.on('error', () => {});
    a.end(body);
    setImmediate(() => a.close(http2.constants.NGHTTP2_CANCEL));
    return request(c, '/twin2', { method: 'POST', body });
  },
  asserts: (r, rl, ml) => {
    check(r.status === 200 && viaProxy(r), `the app got the server's answer (${r.status})`);
    check((ml.match(/HOLDING \/twin2/g) || []).length <= 1, 'the proxy saw it once at most');
    check(!/ 40[9]|DELAYED 410/.test(ml) && !rl.includes('refused'), 'nothing refused');
  },
});

// the proxy forwards the abandoned copy before the app asks again (an image
// scrolled out and straight back in, Intercept off): the copy waits a moment,
// then serves the request asked again; the proxy sees it once, no 410
await scenario('h2-abandoned-forwarded-then-asked-again', {
  mockExtra: ['--delay-path', '/twin3:0.2'],
  expect: ['POST /twin3'],
  run: async c => {
    const body = Buffer.from('same-query-3');
    const a = c.request({ ':method': 'POST', ':path': '/twin3', 'user-agent': 'test-client' });
    a.on('error', () => {});
    a.end(body);
    await sleep(100);
    a.close(http2.constants.NGHTTP2_CANCEL);
    await sleep(600);                    // the proxy forwarded the copy meanwhile
    return request(c, '/twin3', { method: 'POST', body });
  },
  asserts: (r, rl, ml) => {
    check(r.status === 200 && viaProxy(r), `the app got the server's answer (${r.status})`);
    check(rl.includes('waiting in case it asks again'), 'the copy waited');
    check(rl.includes('asked for again by the app'), 'the copy served it');
    check((ml.match(/HOLDING \/twin3/g) || []).length === 1, 'the proxy saw it once');
    check(!/ 40[9]|DELAYED 410/.test(ml) && !rl.includes('refused'), 'nothing refused');
  },
});

// search suggestions as one types: the app gives up on one for the next, same
// start line, another body. Each copy is itself: the abandoned one is refused
// (410), the next one delivered; never the abandoned body in the next one's place
await scenario('h2-abandoned-then-another-body', {
  mockExtra: ['--delay-path', '/sugg:0.3'],
  expect: ['POST /sugg'],
  run: async c => {
    const a = c.request({ ':method': 'POST', ':path': '/sugg', 'user-agent': 'test-client' });
    a.on('error', () => {});
    a.end(Buffer.from('q=ca'));
    await sleep(100);
    a.close(http2.constants.NGHTTP2_CANCEL);
    const r = await request(c, '/sugg', { method: 'POST', body: Buffer.from('q=cas') });
    await sleep(2500);                   // the abandoned copy's wait runs out
    return r;
  },
  asserts: (r, rl, ml) => {
    check(r.status === 200 && viaProxy(r), `the next one answered by the server (${r.status})`);
    check(JSON.parse(r.body).len === 5, `the server got the next one's body, not the abandoned one (${r.body})`);
    check(!/ 409/.test(ml) && !rl.includes('refused: already delivered'), 'no 409');
    check(ml.includes('DELAYED 410'), 'the abandoned copy refused (410)');
  },
});

// the same request, sent again later (a static resource fetched twice): two
// requests of the app, each delivered once, each answered
await scenario('h2-same-request-twice', {
  sameTwice: true,
  expect: ['GET /static.png', 'GET /static.png'],
  run: async c => [await request(c, '/static.png'), await request(c, '/static.png')],
  asserts: ([a, b], rl) => {
    check(a.status === 200 && b.status === 200 && viaProxy(a) && viaProxy(b),
          `both answered through the proxy (${a.status}, ${b.status})`);
    check(!rl.includes('refused'), 'neither refused');
  },
});

// the app resets one stream while the proxy holds it in Intercept
await (async () => {
  console.log('[h2-reset-while-in-proxy]');
  const keylog = path.join(os.tmpdir(), `eptracer-h2-keylog-${process.pid}-r`);
  fs.writeFileSync(keylog, '');
  const mockPort = await freePort(), bridgePort = await freePort();
  const mock = await start('python3', [path.join(HERE, 'burp_style_proxy.py'), '--port', String(mockPort),
    '--cert', args['proxy-cert'], '--key', args['proxy-key'], '--upstream', `127.0.0.1:${bridgePort}`,
    '--delay-path', '/slow:1.5']);
  const relay = await start(args.relay, ['--upstream', String(SERVER_PORT), '--keylog', keylog,
    '--proxy-port', String(mockPort), '--bridge-port', String(bridgePort)]);
  RECEIVED.length = 0;
  const c = connect(relay.port, keylog);
  const req = c.request({ ':method': 'GET', ':path': '/slow', 'user-agent': 'test-client' });
  req.on('error', () => {});
  await sleep(400);
  req.close(http2.constants.NGHTTP2_CANCEL);   // RST_STREAM: the app gives up
  const after = await request(c, '/after');      // the connection is still usable
  await sleep(3500);                             // the proxy forwards the stale one, refused after the grace
  c.close();
  await sleep(300);
  const rl = await stop(relay), ml = await stop(mock);
  fs.rmSync(keylog, { force: true });
  check(!RECEIVED.includes('GET /slow'), `cancelled stream never reached the server (${JSON.stringify(RECEIVED)})`);
  check(RECEIVED.filter(x => x === 'GET /after').length === 1, 'next stream delivered once');
  check(after.status === 200, 'connection still usable after the reset');
  check(rl.includes('abandoned: the app reset its stream'), 'marked ABANDONED on RST_STREAM');
  check(ml.includes('DELAYED 410'), 'late forward refused (410)');
})();

// As many slow requests as the streams the app is allowed (MAX_CONCURRENT_STREAMS,
// 100) are all in the proxy at once: ePtracer queues none of them, so they take
// one proxy delay in all, not one per batch. One more stream waits for a slot
// and the app resets it while it waits: the proxy never sees it.
await (async () => {
  console.log('[h2-all-streams-in-proxy-at-once]');
  const keylog = path.join(os.tmpdir(), `eptracer-h2-keylog-${process.pid}-q`);
  fs.writeFileSync(keylog, '');
  const mockPort = await freePort(), bridgePort = await freePort();
  const holds = Array.from({ length: 100 }, (_, i) => `/hold${i + 1}`);
  const mock = await start('python3', [path.join(HERE, 'burp_style_proxy.py'), '--port', String(mockPort),
    '--cert', args['proxy-cert'], '--key', args['proxy-key'], '--upstream', `127.0.0.1:${bridgePort}`,
    ...holds.flatMap(h => ['--delay-path', `${h}:1.0`])]);
  const relay = await start(args.relay, ['--upstream', String(SERVER_PORT), '--keylog', keylog,
    '--proxy-port', String(mockPort), '--bridge-port', String(bridgePort)]);
  RECEIVED.length = 0;
  const c = connect(relay.port, keylog);
  const t0 = Date.now();
  const slow = holds.map(h => request(c, h));
  await sleep(300);
  const q = c.request({ ':method': 'GET', ':path': '/queued', 'user-agent': 'test-client' });
  q.on('error', () => {});
  await sleep(150);
  q.close(http2.constants.NGHTTP2_CANCEL);       // reset while waiting for a free slot
  const rs = await Promise.all(slow);
  const took = Date.now() - t0;
  await sleep(300);
  c.close();
  await sleep(300);
  const rl = await stop(relay), ml = await stop(mock);
  fs.rmSync(keylog, { force: true });
  check(rs.every(r => r.status === 200), `the ${holds.length} slow streams answered`);
  check(took < 4000, `all in the proxy at once: ${took} ms for ${holds.length} requests held 1 s each`);
  check(!RECEIVED.includes('GET /queued') && RECEIVED.length === holds.length,
        `server received only the ${holds.length} (${RECEIVED.length})`);
  check(!ml.includes('/queued'), 'the cancelled request was never even shown to the proxy');
})();

// The server speaks first: an h2 server sends its SETTINGS as soon as its
// handshake ends (Cloudflare even in 0.5-RTT). A raw client that waits before
// its own preface makes sure those bytes reach ePtracer before the app's.
await (async () => {
  console.log('[h2-server-speaks-first]');
  const keylog = path.join(os.tmpdir(), `eptracer-h2-keylog-${process.pid}-e`);
  fs.writeFileSync(keylog, '');
  const mockPort = await freePort(), bridgePort = await freePort();
  const mock = await start('python3', [path.join(HERE, 'burp_style_proxy.py'), '--port', String(mockPort),
    '--cert', args['proxy-cert'], '--key', args['proxy-key'], '--upstream', `127.0.0.1:${bridgePort}`]);
  const relay = await start(args.relay, ['--upstream', String(SERVER_PORT), '--keylog', keylog,
    '--proxy-port', String(mockPort), '--bridge-port', String(bridgePort)]);
  RECEIVED.length = 0;

  const frame = (type, flags, stream, payload) => {
    const h = Buffer.alloc(9);
    h.writeUIntBE(payload.length, 0, 3); h[3] = type; h[4] = flags; h.writeUInt32BE(stream, 5);
    return Buffer.concat([h, payload]);
  };
  // HPACK: literal header field without indexing, new name, no Huffman
  const hpack = fields => Buffer.concat(fields.map(([n, v]) =>
    Buffer.concat([Buffer.from([0x00, n.length]), Buffer.from(n), Buffer.from([v.length]), Buffer.from(v)])));

  const result = await new Promise(resolve => {
    const s = tls.connect({ host: '127.0.0.1', port: relay.port, servername: AUTHORITY,
                            ca: fs.readFileSync(args.ca), ALPNProtocols: ['h2'] });
    s.on('keylog', line => fs.appendFileSync(keylog, line));
    let buf = Buffer.alloc(0), body = '', goaway = false, done = false;
    const finish = () => { if (!done) { done = true; s.destroy(); resolve({ body, goaway, alpn: s.alpnProtocol }); } };
    s.on('secureConnect', () => setTimeout(() => {
      s.write(Buffer.concat([
        Buffer.from('PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'),
        frame(4, 0, 0, Buffer.alloc(0)),
        frame(1, 0x5, 1, hpack([[':method', 'GET'], [':scheme', 'https'], [':path', '/early'],
                                [':authority', AUTHORITY], ['user-agent', 'test-client']])),
      ]));
    }, 300));
    s.on('data', d => {
      buf = Buffer.concat([buf, d]);
      while (buf.length >= 9) {
        const len = buf.readUIntBE(0, 3), type = buf[3], flags = buf[4], stream = buf.readUInt32BE(5) & 0x7fffffff;
        if (buf.length < 9 + len) break;
        const payload = buf.subarray(9, 9 + len);
        buf = buf.subarray(9 + len);
        if (type === 4 && !(flags & 1)) s.write(frame(4, 1, 0, Buffer.alloc(0)));   // ACK SETTINGS
        if (type === 7) { goaway = true; finish(); }
        if (type === 0 && stream === 1) {
          body += payload.toString();
          if (flags & 1) finish();
        }
        if (type === 3 && stream === 1) finish();   // RST_STREAM
      }
    });
    s.on('error', finish);
    s.on('close', finish);
    setTimeout(finish, 8000);
  });

  await sleep(300);
  const rl = await stop(relay); await stop(mock);
  fs.rmSync(keylog, { force: true });
  check(result.alpn === 'h2', `h2 negotiated (${result.alpn})`);
  check(!result.goaway, 'no GOAWAY: the server session kept its SETTINGS');
  check(result.body.includes('"path":"/early"'), `answer from the real server reached the app (${result.body.slice(0, 60) || 'none'})`);
  check(JSON.stringify(RECEIVED) === '["GET /early"]', `server received it exactly once (${JSON.stringify(RECEIVED)})`);
  if (!result.body) console.log(rl.split('\n').filter(l => l.includes('[bridge]')).slice(-6).join('\n'));
})();

await scenario('h2-trailers', {
  expect: ['POST /trailers'],
  run: c => request(c, '/trailers', { method: 'POST', body: Buffer.from('\0\0\0\0\x05hello'),
                                      headers: { 'content-type': 'application/grpc', te: 'trailers' } }),
  asserts: r => {
    check(r.status === 200 && viaProxy(r), 'gRPC-style call through the proxy');
    check(r.trailers && r.trailers['grpc-status'] === '0', `trailers reached the app (${JSON.stringify(r.trailers)})`);
  },
});

// A proxy that drops HTTP/1.1 trailers (Caido): gRPC's status travels in
// them, so they ride among the header fields to the proxy, and go back to the
// app as trailers.
await scenario('h2-trailers-proxy-drops-them', {
  mockExtra: ['--drop-trailers'],
  expect: ['POST /trailers'],
  run: c => request(c, '/trailers', { method: 'POST', body: Buffer.from('\0\0\0\0\x05hello'),
                                      headers: { 'content-type': 'application/grpc', te: 'trailers' } }),
  asserts: r => {
    check(r.status === 200 && viaProxy(r), 'gRPC-style call through the proxy');
    check(r.trailers && r.trailers['grpc-status'] === '0' && r.trailers['grpc-message'] === 'ok',
          `trailers reached the app as trailers (${JSON.stringify(r.trailers)})`);
    check(!('grpc-status' in r.headers), 'and not as headers');
  },
});

// A server-streaming call, noting when each piece reaches the app
function streamCall(c, reqPath, { cancelAfterFirst = false } = {}) {
  return new Promise(resolve => {
    const t0 = Date.now();
    const req = c.request({ ':method': 'POST', ':path': reqPath, 'user-agent': 'test-client',
                            'content-type': 'application/grpc', te: 'trailers' });
    const res = { status: 0, headers: {}, pieces: [], trailers: null, t0, error: null };
    req.on('response', h => { res.status = h[':status']; res.headers = h; });
    req.on('trailers', t => { res.trailers = t; });
    req.on('data', d => {
      res.pieces.push({ at: Date.now() - t0, data: d.toString() });
      if (cancelAfterFirst) {
        req.close(http2.constants.NGHTTP2_CANCEL);
        setTimeout(() => resolve(res), 300);
      }
    });
    req.on('end', () => resolve(res));
    req.on('error', e => { res.error = e; resolve(res); });
    req.on('close', () => setTimeout(() => resolve(res), 50));
    req.end(Buffer.from('\0\0\0\0\x00'));
  });
}
const bodyOf = r => r.pieces.map(p => p.data).join('');

// The proxy passes a chunked answer on as it comes: so does ePtracer, both
// ways. Each message reaches the app long before the server ends the call.
await scenario('h2-stream-through-proxy', {
  mockExtra: ['--stream-responses'],
  expect: ['POST /stream-a'],
  run: c => streamCall(c, '/stream-a'),
  asserts: (r, rl, ml) => {
    const ended = STREAM_LOG['/stream-a'] && STREAM_LOG['/stream-a'].ended;
    const first = r.pieces.length ? r.pieces[0].at : -1;
    check(r.status === 200 && viaProxy(r), 'answered through the proxy');
    check(bodyOf(r) === 'msg1;msg2;msg3;', `every message reached the app (${bodyOf(r)})`);
    check(first >= 0 && first < 2500 && r.t0 + first < ended,
          `the first message came while the server was still answering (${first} ms)`);
    check(r.trailers && r.trailers['grpc-status'] === '0', 'trailers at the end');
    check(ml.includes('STREAMED /stream-a'), 'the proxy passed it on as it came');
    check(rl.includes('the proxy passes the streamed answer on'), 'ePtracer saw the proxy stream it');
  },
});

// The proxy holds the whole answer (Caido, Burp by default): the app would
// starve, so it gets the stream from the server; the proxy still records it.
await scenario('h2-stream-proxy-holds', {
  expect: ['POST /stream-b'],
  // gRPC keepalive: the app PINGs while the stream runs, and calls the
  // connection dead if no ACK comes back
  run: async c => {
    const pings = [];
    const timers = [1500, 3500].map(t => setTimeout(() => {
      const sent = Date.now();
      c.ping(err => pings.push(err ? -1 : Date.now() - sent));
    }, t));
    const r = await streamCall(c, '/stream-b');
    timers.forEach(clearTimeout);
    await sleep(1200);
    r.pings = pings;
    return r;
  },
  asserts: (r, rl, ml) => {
    check(r.pings.length === 2 && r.pings.every(ms => ms >= 0 && ms < 1000),
          `keepalive PINGs acknowledged during the stream (${JSON.stringify(r.pings)} ms)`);
    const ended = STREAM_LOG['/stream-b'] && STREAM_LOG['/stream-b'].ended;
    const first = r.pieces.length ? r.pieces[0].at : -1;
    check(r.status === 200, `status 200 (${r.status})`);
    check(bodyOf(r) === 'msg1;msg2;msg3;', `every message reached the app (${bodyOf(r)})`);
    check(first >= 0 && r.t0 + first < ended,
          `the app had messages before the server ended the call (${first} ms)`);
    check(r.trailers && r.trailers['grpc-status'] === '0', 'trailers at the end');
    check(rl.includes('the proxy holds the streamed answer'), 'answered from the server');
    check(ml.includes('request POST /stream-b'), 'the proxy saw the request');
  },
});

// The app cancels a stream it is being answered on: the server's stream goes
// too, instead of running on for nobody.
await scenario('h2-stream-app-cancels', {
  mockExtra: ['--stream-responses'],
  expect: ['POST /stream-c'],
  run: async c => { const r = await streamCall(c, '/stream-c', { cancelAfterFirst: true });
                    await sleep(500); return r; },
  asserts: (r, rl) => {
    const log = STREAM_LOG['/stream-c'] || {};
    check(r.pieces.length >= 1, 'the first message arrived');
    check(log.cancelled && !log.ended, 'the server stream was cancelled, not run to its end');
    check(rl.includes('the app reset its stream while it was being answered'),
          'ePtracer cancelled it on the server');
  },
});

// A bidirectional stream (gRPC heartbeats): the app never ends its side and
// waits for an answer to each message. A proxy needs a whole request before it
// forwards anything, so this one goes to the server directly, both ways.
await scenario('h2-bidirectional-stream', {
  expect: ['POST /bidi', 'GET /after-bidi'],
  run: async c => {
    const req = c.request({ ':method': 'POST', ':path': '/bidi', 'user-agent': 'test-client',
                            'content-type': 'application/grpc', te: 'trailers' }, { endStream: false });
    const got = [], res = { acks: [], trailers: null, other: null };
    req.on('data', d => got.push({ at: Date.now(), d: d.toString() }));
    req.on('trailers', t => { res.trailers = t; });
    const ended = new Promise(r => req.on('end', r));
    for (let i = 1; i <= 3; i++) {
      const sent = Date.now();
      req.write(`hb${i}`);
      await sleep(1500);
      const ack = got.find(g => g.d.includes(`ack:hb${i}`));
      res.acks.push(ack ? ack.at - sent : -1);
    }
    res.other = await request(c, '/after-bidi');   // the connection still serves the rest
    req.end();
    await Promise.race([ended, sleep(3000)]);
    return res;
  },
  asserts: (r, rl, ml) => {
    // the first message waits out the quiet second that tells a stream apart
    check(r.acks.length === 3 && r.acks[0] >= 0 && r.acks[0] < 1500 &&
          r.acks.slice(1).every(ms => ms >= 0 && ms < 500),
          `every heartbeat answered (${JSON.stringify(r.acks)} ms)`);
    check(r.trailers && r.trailers['grpc-status'] === '0', 'the stream ended with its trailers');
    check(r.other && r.other.status === 200 && viaProxy(r.other),
          'the other requests still go through the proxy');
    check(rl.includes('relayed to the server directly'), 'relayed directly (logged)');
    check(!ml.includes('/bidi'), 'the proxy never saw the stream');
  },
});

server.close();
console.log(`\n${FAIL ? 'FAILED' : 'PASSED'} (${FAIL} failure${FAIL === 1 ? '' : 's'})`);
process.exit(FAIL ? 1 : 0);
