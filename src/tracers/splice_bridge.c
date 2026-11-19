/*
 * Splice bridge — see include/splice_bridge.h.
 */

#include "splice_bridge.h"
#include "http1_frame.h"
#include "proxy_bridge.h"
#include "tls_keys.h"
#include "tls_splice.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include <openssl/ssl.h>

/* Requests of one connection that can be in flight at once: far beyond what an
 * HTTP/1.1 client does on a single connection */
#define BRIDGE_MSG_RING        256
/* Requests of one HTTP/2 connection handed to the proxy at once, each on its
 * own (kept-alive) connection to it. It is also the MAX_CONCURRENT_STREAMS the
 * app is told, so every stream the app may open is in the proxy at once: the
 * bridge never queues what the app sent in parallel. HTTP/1.1 answers must
 * reach the app in order, so one at a time there. */
#ifndef BRIDGE_FRONT_PARALLEL
#define BRIDGE_FRONT_PARALLEL  100
#endif
/* How long a request whose proxy connection died unanswered waits before it is
 * sent again: the proxy may still be forwarding the first copy */
#define BRIDGE_RESEND_GRACE_MS 300
/* Biggest message buffered whole on its way through the proxy */
#define BRIDGE_MAX_MESSAGE     (64u * 1024 * 1024)
#define BRIDGE_DEFAULT_TIMEOUT (120 * 1000)
/* An answer still coming this long after its head is passed on as it comes
 * (a gRPC or SSE stream never ends; a long download ends late) */
#define BRIDGE_STREAM_AFTER_MS 1000
/* ... and if the proxy has let nothing of it through this long after, it
 * holds it (it buffers whole responses): the app gets it from the server */
#define BRIDGE_STREAM_FALLBACK_MS 2000
/* A streamed answer that went to the app directly: how long the proxy may
 * still send its own copy before its connection is closed */
#define BRIDGE_STREAM_LINGER_MS 5000

/* Who passes a streamed answer to the app */
enum stream_src {
	SRC_UNDECIDED = 0,
	SRC_PROXY,               /* the proxy lets it through: from FRONT */
	SRC_DIRECT,              /* the proxy holds it: from the server, by ePtracer */
};

enum msg_state {
	MSG_FREE = 0,
	MSG_PENDING,
	MSG_DELIVERED,
	MSG_DROPPED,
	MSG_ABANDONED,
};

struct dbuf {
	char  *p;
	size_t len, cap;
};

struct bridge_msg {
	uint64_t n;
	enum msg_state state;
	int is_head;
	struct dbuf req;         /* the request as the proxy gets it, until answered */
	char host[256];          /* its CONNECT host towards the proxy (Host, else SNI) */
	int handed;              /* written to the proxy at least once: it may come back */
	uint64_t seq;            /* order of the first hand-over, across all flows */
	int32_t app_stream;      /* HTTP/2: the app's stream; 0 on HTTP/1.1 */
	int32_t srv_stream;      /* HTTP/2: the stream it was delivered on */
	struct dbuf resp;        /* HTTP/2: the server's answer, as HTTP/1.1 */
	int resp_state;          /* HTTP/2: 0 waiting, 1 complete, -1 failed */
	int resends;             /* sent again after the proxy hung up unanswered */
	/* Each request travels on a connection to the proxy of its own, closed
	 * once answered: what comes back on it can only be its answer. */
	struct proxy_front *front;
	struct dbuf front_in;
	int sending;             /* being handed to a new connection right now */
	int answered;            /* the app has its answer */
	/* The proxy hung up on it without answering. If it was delivered the app
	 * gets the server's answer straight from UPSTREAM (the proxy did see it
	 * on its way); if not, it is sent again after a grace period, in case the
	 * proxy was still about to forward it. */
	int lost;
	uint64_t lost_ms;
	struct dbuf answer;      /* the server's answer, kept until the app has one */

	/* An answer passed on as it comes (bridge_pump()) */
	uint64_t headed_ms;      /* its head came from the server; 0: not yet */
	int sstate;              /* UPSTREAM streams it to the proxy */
	int pumping;             /* ... right now: the slot must not be reused */
	enum stream_src src;
	int dbegun;              /* SRC_DIRECT: the app has the head */
	uint64_t stream_ms;      /* when UPSTREAM started streaming it */
	uint64_t done_ms;        /* SRC_DIRECT: when the app got the end */
	struct dbuf up_chunk;    /* HTTP/2: server payload the pump has not taken */
	struct dbuf strailers;   /* HTTP/2: the server's trailers, "name: value\r\n" */
	/* HTTP/2: the names of the server's trailers ("name\n" each), carried to
	 * the proxy among the answer's header fields: HTTP/1.1 proxies drop
	 * trailers (Caido does), and gRPC's status travels in them. They go back
	 * to the app as trailers, as the proxy left them. */
	struct dbuf tnames;
	/* what the app gets if answered directly, until the proxy is seen passing
	 * it on: the head, and the body so far (HTTP/2 payload, or HTTP/1.1 bytes
	 * as framed by the server) */
	struct dbuf dhead, dbody;
	int fstream;             /* FRONT: the proxy's answer goes to the app as it comes */
	int fkeep;               /* ... on a connection to keep once it ends */
	struct h1_body fbody;
	/* HTTP/2: why the server side gave no answer, for the proxy's 502; the
	 * app had the server's own RST_STREAM instead, never the proxy's 502 */
	const char *srv_why;
	int revived;             /* abandoned, then asked for again: see bridge_new_msg() */
};

struct bridge_h2;

struct bridge_flow {
	uint64_t id;
	int refs;                         /* under bridge_lock */
	struct bridge_flow *next;

	pthread_mutex_t lock;             /* everything below */
	pthread_cond_t  cond;             /* server bytes arrived, or the flow ended */
	int alive;
	int client_fd, server_fd;
	uint32_t pid;
	char authority[256];
	int port;
	struct tls_splice *s;
	int bypass;                       /* not HTTP/1.x: relayed without the proxy */
	int opaque_logged;                /* the "relayed opaque" note was already made */
	int unseen_logged;                /* the "records relayed unread" note was made */
	int late_logged;                  /* ... and the one saying the keys came after all */
	int fail;                         /* tear down after the current step */

	/* app -> proxy. Requests go to the proxy one at a time: the next one is
	 * sent when the previous answer is back, which never relies on the proxy
	 * supporting pipelining, and lets a request the app cancelled while it
	 * waited in the queue never be shown at all. */
	struct dbuf c2s;                  /* app plaintext not framed yet */
	uint64_t next_msg;
	struct bridge_msg msgs[BRIDGE_MSG_RING];
	struct bridge_h2 *h2;             /* the app negotiated HTTP/2 */

	/* proxy -> app */
	uint64_t front_floor;             /* oldest request not settled yet */
	struct proxy_front *front;        /* after a 101: the app side of the stream */
	/* Connections to the proxy whose last request was answered, kept alive
	 * for the next request to the same host: one request at a time on each,
	 * so what comes back on it is still that request's answer. */
	struct {
		struct proxy_front *pf;
		char host[256];
	} idle[BRIDGE_FRONT_PARALLEL];
	int nidle;

	/* the real server, for requests the proxy sends on its own (Repeater) */
	struct sockaddr_storage peer;
	socklen_t peer_len;

	/* server -> UPSTREAM */
	struct dbuf resp;
	int server_closed;

	/* After a 101 (WebSocket) the connection carries two byte streams, both
	 * through the proxy: app <-> FRONT here, and the UPSTREAM connection that
	 * delivered the upgrade <-> the server (bridge_ws_relay()). */
	int ws;                           /* the server answered 101 */
	int ws_front;                     /* the proxy's 101 reached the app as well */
	int ws_evfd;                      /* wakes the UPSTREAM relay */
	struct dbuf ws_out;               /* app bytes waiting for FRONT */
};

/* HTTP/2 on both legs of the app's session (tracers/splice_bridge_h2.c) */
static int  bridge_h2_detect(const uint8_t *b, size_t n);
static struct bridge_h2 *bridge_h2_new(struct bridge_flow *f);
static void bridge_h2_free(struct bridge_h2 *h);
static int  bridge_h2_app_data(struct bridge_flow *f, const uint8_t *b, size_t n);
static int  bridge_h2_server_data(struct bridge_flow *f, const uint8_t *b, size_t n);
static void bridge_request_host(const char *req, size_t len, char *out, size_t cap);
static void bridge_request_path(const char *req, size_t len, char *out, size_t cap);
static int  bridge_h2_deliver(struct bridge_flow *f, struct bridge_msg *m,
			      const char *req, size_t len);
static int  bridge_h2_closing(struct bridge_flow *f);
static void bridge_h2_refuse_app(struct bridge_flow *f, struct bridge_msg *m);
static int  bridge_h2_app_response(struct bridge_flow *f, struct bridge_msg *m,
				   const char *resp, size_t len);
/* an answer to the app as it comes: head, payload, end (trailers), or cut */
static int  bridge_h2_app_stream_begin(struct bridge_flow *f, struct bridge_msg *m,
				       const char *head, size_t len);
static int  bridge_h2_app_stream_data(struct bridge_flow *f, struct bridge_msg *m,
				      const char *p, size_t n);
static int  bridge_h2_app_stream_end(struct bridge_flow *f, struct bridge_msg *m,
				     const char *trailers, size_t tlen);
static void bridge_h2_app_stream_abort(struct bridge_flow *f, struct bridge_msg *m);
/* the server's answer to m as it comes: its head (as HTTP/1.1, chunked) */
static int  bridge_h2_stream_head(struct bridge_flow *f, struct bridge_msg *m, struct dbuf *head);
static void bridge_h2_cancel_srv(struct bridge_flow *f, struct bridge_msg *m);
static void bridge_h2_tick(struct bridge_flow *f);

static uint64_t bridge_now_ms(void);
static void bridge_tomb_add(struct bridge_flow *f, const struct bridge_msg *m);
static int  bridge_head_close(const char *p, size_t head_len);
static void bridge_front_park(struct bridge_flow *f, struct bridge_msg *m, int keep);
static int  bridge_seal_to_app(struct bridge_flow *f, uint8_t inner, const void *b, size_t n);

/*
 * Request identity, with nothing added to the request and nothing in the
 * proxy's history but the real host and port. Each request goes to the proxy
 * as CONNECT host:port, on a kept-alive connection; what the proxy forwards
 * to UPSTREAM is recognised among the requests it was handed and still waits
 * for (bridge_match()):
 *   - the same bytes: that request (forwarded untouched);
 *   - the same start line: that request (headers or body edited), unless the
 *     bytes are those of one the app abandoned (that one, below);
 *   - the same bytes as one delivered and still unanswered: a second copy (a
 *     retry of the proxy), refused;
 *   - one the app gave up on while the proxy held it: refused, the app may
 *     already have sent it again (bridge_tomb). If the app asks for the very
 *     same request again while that copy is still in the proxy, the copy
 *     serves the new request instead (bridge_new_msg()): nothing is refused.
 *     On HTTP/2 a copy abandoned moments ago waits a little for that first;
 *   - anything else is the proxy's own (Repeater, Intruder, a target edited
 *     by hand): sent to the server on a connection of ePtracer's own, never
 *     on the app's session (bridge_direct()).
 * Among equals the oldest request handed to the proxy wins.
 */
#define BRIDGE_TOMB_COUNT    256
#define BRIDGE_TOMB_MS       (10 * 60 * 1000)
/* An abandoned request's copy that comes back this soon waits that long for
 * the app to ask for it again (images scrolled out and straight back in) */
#define BRIDGE_TOMB_GRACE_MS 2000
#define BRIDGE_DEST_COUNT    128
#define BRIDGE_DIRECT_TIMEOUT_MS 10000
#define BRIDGE_LOG_PATH 160   /* longest request target in a log line */
#define BRIDGE_DUP_TEXT "ePtracer: already delivered once, not sent again"

/* A request the app abandoned after the proxy saw it */
struct bridge_tomb {
	char host[256];
	int port;
	uint64_t hash;           /* of the whole request */
	char line[512];          /* its start line */
	uint64_t ms;
	int used;
	int h2;                  /* the app may ask again on the same connection */
};
static struct bridge_tomb bridge_tombs[BRIDGE_TOMB_COUNT];
static unsigned bridge_tomb_cursor;

/* Where each host the app talked to really is: the address its spliced
 * connection reached, so that a request of the proxy's own goes to the same
 * server without a DNS lookup (none is possible from a static binary on
 * Android) */
struct bridge_dest {
	char host[256];
	int port;
	struct sockaddr_storage addr;
	socklen_t len;
	int used;
};
static struct bridge_dest bridge_dests[BRIDGE_DEST_COUNT];
static unsigned bridge_dest_cursor;

static uint64_t bridge_handover_seq;
static SSL_CTX *bridge_direct_ctx;

static struct splice_bridge_cfg bridge_cfg;
static struct splice_bridge_stats bridge_stats;
static pthread_mutex_t bridge_lock = PTHREAD_MUTEX_INITIALIZER;
static struct bridge_flow *bridge_flows;
static uint64_t bridge_next_id = 1;
static SSL_CTX *bridge_upstream_ctx;
static int bridge_listen_fd = -1;
static int bridge_port;
static volatile int bridge_running;
static pthread_t bridge_accept_thread;

/* ---- small helpers ----------------------------------------------------- */

static void bridge_log(const char *fmt, ...)
{
	if (!bridge_cfg.log)
		return;
	char line[512];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(line, sizeof(line), fmt, ap);
	va_end(ap);
	bridge_cfg.log(bridge_cfg.user, line);
}

static void bridge_count(unsigned long *counter)
{
	pthread_mutex_lock(&bridge_lock);
	(*counter)++;
	pthread_mutex_unlock(&bridge_lock);
}

static int dbuf_put(struct dbuf *b, const void *d, size_t n)
{
	if (n > BRIDGE_MAX_MESSAGE * 2 || b->len > BRIDGE_MAX_MESSAGE * 2 - n)
		return -1;
	if (b->len + n > b->cap) {
		size_t cap = b->cap ? b->cap : 16384;
		while (cap < b->len + n)
			cap *= 2;
		char *p = realloc(b->p, cap);
		if (!p)
			return -1;
		b->p = p;
		b->cap = cap;
	}
	memcpy(b->p + b->len, d, n);
	b->len += n;
	return 0;
}

static void dbuf_drop(struct dbuf *b, size_t n)
{
	if (n >= b->len) {
		b->len = 0;
		return;
	}
	memmove(b->p, b->p + n, b->len - n);
	b->len -= n;
}

static void dbuf_free(struct dbuf *b)
{
	free(b->p);
	memset(b, 0, sizeof(*b));
}

static int bridge_write_all(int fd, const void *buf, size_t len)
{
	const char *p = buf;
	while (len) {
		ssize_t n = write(fd, p, len);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			return -1;
		p += n;
		len -= (size_t)n;
	}
	return 0;
}

static void bridge_nodelay(int fd)
{
	int one = 1;
	setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
}

static struct bridge_msg *bridge_msg(struct bridge_flow *f, uint64_t n)
{
	struct bridge_msg *m = &f->msgs[n % BRIDGE_MSG_RING];
	return m->state != MSG_FREE && m->n == n ? m : NULL;
}

/* ---- flow table -------------------------------------------------------- */

static struct bridge_flow *flow_get(uint64_t id)
{
	struct bridge_flow *f;
	pthread_mutex_lock(&bridge_lock);
	for (f = bridge_flows; f; f = f->next)
		if (f->id == id) {
			f->refs++;
			break;
		}
	pthread_mutex_unlock(&bridge_lock);
	return f;
}

static void flow_put(struct bridge_flow *f)
{
	int last;
	pthread_mutex_lock(&bridge_lock);
	last = --f->refs == 0;
	if (last) {
		struct bridge_flow **pp = &bridge_flows;
		while (*pp && *pp != f)
			pp = &(*pp)->next;
		if (*pp)
			*pp = f->next;
	}
	pthread_mutex_unlock(&bridge_lock);
	if (!last)
		return;
	bridge_h2_free(f->h2);
	tls_splice_free(f->s);
	if (f->ws_evfd >= 0)
		close(f->ws_evfd);
	dbuf_free(&f->ws_out);
	dbuf_free(&f->c2s);
	dbuf_free(&f->resp);
	for (size_t i = 0; i < BRIDGE_MSG_RING; i++) {
		dbuf_free(&f->msgs[i].req);
		dbuf_free(&f->msgs[i].resp);
		dbuf_free(&f->msgs[i].front_in);
		dbuf_free(&f->msgs[i].answer);
		dbuf_free(&f->msgs[i].up_chunk);
		dbuf_free(&f->msgs[i].strailers);
		dbuf_free(&f->msgs[i].tnames);
		dbuf_free(&f->msgs[i].dhead);
		dbuf_free(&f->msgs[i].dbody);
	}
	pthread_mutex_destroy(&f->lock);
	pthread_cond_destroy(&f->cond);
	free(f);
}

/* ---- the at-most-once point -------------------------------------------- */

/*
 * The only place a request coming back from the proxy can reach the server.
 * Called with f->lock held. Returns the HTTP status to answer the proxy with
 * when the request is refused, 0 when it was delivered.
 */
static int bridge_deliver(struct bridge_flow *f, uint64_t n, const char *req, size_t len)
{
	struct bridge_msg *m = bridge_msg(f, n);

	if (!m) {
		bridge_count(&bridge_stats.rejected_late);
		bridge_log("[bridge] %llu.%llu refused: never issued",
			   (unsigned long long)f->id, (unsigned long long)n);
		return 400;
	}
	if (m->state == MSG_DELIVERED) {
		bridge_count(&bridge_stats.rejected_duplicate);
		bridge_log("[bridge] %llu.%llu refused: already delivered (duplicate)",
			   (unsigned long long)f->id, (unsigned long long)n);
		return 409;
	}
	if (m->state != MSG_PENDING || !f->alive) {
		bridge_count(&bridge_stats.rejected_late);
		bridge_log("[bridge] %llu.%llu refused: %s",
			   (unsigned long long)f->id, (unsigned long long)n,
			   m->state == MSG_DROPPED ? "the proxy already answered the app" :
			   "the app abandoned it");
		return 410;
	}
	if (f->h2 && bridge_h2_closing(f)) {
		/* the server sent GOAWAY: no new stream on this connection. Not
		 * sent; the app was told to retry it on a new connection */
		m->state = MSG_DROPPED;
		bridge_count(&bridge_stats.rejected_late);
		bridge_h2_refuse_app(f, m);
		bridge_log("[bridge] %llu.%llu not delivered: the server is closing this connection "
			   "(GOAWAY); the app retries it on a new one", (unsigned long long)f->id,
			   (unsigned long long)n);
		return 503;
	}
	/* Delivered from now on, whatever the write below does: a partial write
	 * may already have reached the server, and it must never be retried. */
	m->state = MSG_DELIVERED;
	bridge_count(&bridge_stats.delivered);
	char dhost[256], dpath[512];
	bridge_request_host(req, len, dhost, sizeof(dhost));
	bridge_request_path(req, len, dpath, sizeof(dpath));
	bridge_log("[bridge] %llu.%llu %s%s delivered (%zu bytes)",
		   (unsigned long long)f->id, (unsigned long long)n,
		   dhost[0] ? dhost : f->authority, dpath, len);
	int rc = f->h2 ? bridge_h2_deliver(f, m, req, len) :
			 tls_splice_send(f->s, SPLICE_C2S, TLS_CT_APPLICATION_DATA,
					 (const uint8_t *)req, len);
	if (rc != 0) {
		/* HTTP/1.1 has no way to resynchronize after a broken write; an
		 * HTTP/2 stream that could not be opened only fails itself */
		if (!f->h2)
			f->fail = 1;
		bridge_log("[bridge] %llu.%llu: the write to the server failed",
			   (unsigned long long)f->id, (unsigned long long)n);
		return 502;
	}
	return 0;
}

/* The app is gone (or the proxy is): whatever it still waits for must never
 * be delivered. Called with f->lock held. */
static void bridge_settle_pending(struct bridge_flow *f, enum msg_state to)
{
	for (size_t i = 0; i < BRIDGE_MSG_RING; i++)
		if (f->msgs[i].state == MSG_PENDING) {
			f->msgs[i].state = to;
			if (to == MSG_ABANDONED && f->msgs[i].handed && f->msgs[i].req.len)
				bridge_tomb_add(f, &f->msgs[i]);
			bridge_count(to == MSG_DROPPED ? &bridge_stats.dropped_by_proxy :
						    &bridge_stats.abandoned);
			bridge_log("[bridge] %llu.%llu %s", (unsigned long long)f->id,
				   (unsigned long long)f->msgs[i].n,
				   to == MSG_DROPPED ? "dropped (proxy closed)" : "abandoned by the app");
		}
}

/* Wake the UPSTREAM relay of a WebSocket flow: server bytes, or the end */
static void bridge_ws_wake(struct bridge_flow *f)
{
	uint64_t one = 1;
	if (f->ws_evfd >= 0 && write(f->ws_evfd, &one, sizeof(one)) < 0) {
		/* the counter is full: the relay is awake already */
	}
}

/* ---- splice hooks (called with f->lock held) --------------------------- */

static int bridge_forward(void *user, enum splice_dir to, const uint8_t *b, size_t n)
{
	struct bridge_flow *f = user;
	return bridge_write_all(to == SPLICE_C2S ? f->server_fd : f->client_fd, b, n);
}

static void bridge_need_keys(void *user)
{
	(void)user;
	if (bridge_cfg.need_keys)
		bridge_cfg.need_keys(bridge_cfg.user);
}

/* ---- request identity (see bridge_match) ------------------------------- */

static uint64_t bridge_hash(const char *p, size_t n)
{
	uint64_t h = 1469598103934665603ULL;   /* FNV-1a */
	for (size_t i = 0; i < n; i++) {
		h ^= (uint8_t)p[i];
		h *= 1099511628211ULL;
	}
	return h;
}

/* The start line ("GET /path HTTP/1.1"), without its CRLF */
static size_t bridge_start_line(const char *p, size_t n)
{
	size_t i = 0;
	while (i < n && p[i] != '\r' && p[i] != '\n')
		i++;
	return i;
}

static int bridge_same_line(const char *a, size_t al, const char *b, size_t bl)
{
	size_t x = bridge_start_line(a, al), y = bridge_start_line(b, bl);
	return x && x == y && !memcmp(a, b, x);
}

/* m was abandoned by the app after the proxy saw it: remember it, so that a
 * late forward is refused. Called with f->lock held. */
static void bridge_tomb_add(struct bridge_flow *f, const struct bridge_msg *m)
{
	size_t l = bridge_start_line(m->req.p, m->req.len);
	pthread_mutex_lock(&bridge_lock);
	struct bridge_tomb *t = &bridge_tombs[bridge_tomb_cursor++ % BRIDGE_TOMB_COUNT];
	memset(t, 0, sizeof(*t));
	snprintf(t->host, sizeof(t->host), "%s", m->host);
	t->port = f->port;
	t->hash = bridge_hash(m->req.p, m->req.len);
	l = l < sizeof(t->line) - 1 ? l : sizeof(t->line) - 1;
	memcpy(t->line, m->req.p, l);
	t->ms = bridge_now_ms();
	t->used = 1;
	t->h2 = f->h2 != NULL;
	pthread_mutex_unlock(&bridge_lock);
}

/* Is req the late forward of an abandoned request? Consumed when it is: only
 * the proxy's first copy is refused, a later Repeater copy goes through. */
static int bridge_tomb_find(const char *host, int port, const char *req, size_t len)
{
	uint64_t h = bridge_hash(req, len), now = bridge_now_ms();
	size_t l = bridge_start_line(req, len);
	int hit = -1;

	for (unsigned i = 0; i < BRIDGE_TOMB_COUNT; i++) {
		struct bridge_tomb *t = &bridge_tombs[i];
		if (!t->used || now - t->ms > BRIDGE_TOMB_MS || t->port != port ||
		    strcasecmp(t->host, host))
			continue;
		if (t->hash == h)
			return (int)i;
		if (hit < 0 && strlen(t->line) == l && !memcmp(t->line, req, l))
			hit = (int)i;
	}
	return hit;
}

/* Is req, byte for byte, a request the app abandoned? */
static int bridge_tomb_exact(const char *host, int port, const char *req, size_t len)
{
	pthread_mutex_lock(&bridge_lock);
	int hit = bridge_tomb_find(host, port, req, len);
	int exact = hit >= 0 && bridge_tombs[hit].hash == bridge_hash(req, len);
	pthread_mutex_unlock(&bridge_lock);
	return exact;
}

/* Was req abandoned by the app less than BRIDGE_TOMB_GRACE_MS ago, on an
 * HTTP/2 connection (where it can ask for it again: bridge_new_msg())? */
static int bridge_tomb_fresh(const char *host, int port, const char *req, size_t len)
{
	pthread_mutex_lock(&bridge_lock);
	int hit = bridge_tomb_find(host, port, req, len);
	int fresh = hit >= 0 && bridge_tombs[hit].h2 &&
		    bridge_now_ms() - bridge_tombs[hit].ms < BRIDGE_TOMB_GRACE_MS;
	pthread_mutex_unlock(&bridge_lock);
	return fresh;
}

static int bridge_tomb_take(const char *host, int port, const char *req, size_t len)
{
	pthread_mutex_lock(&bridge_lock);
	int hit = bridge_tomb_find(host, port, req, len);
	if (hit >= 0)
		bridge_tombs[hit].used = 0;
	pthread_mutex_unlock(&bridge_lock);
	return hit >= 0;
}

/* host:port was reached at f's server address. Called with f->lock held. */
static void bridge_dest_add(const struct bridge_flow *f, const char *host)
{
	if (!host[0] || !f->peer_len)
		return;
	pthread_mutex_lock(&bridge_lock);
	struct bridge_dest *d = NULL;
	for (unsigned i = 0; i < BRIDGE_DEST_COUNT && !d; i++)
		if (bridge_dests[i].used && bridge_dests[i].port == f->port &&
		    !strcasecmp(bridge_dests[i].host, host))
			d = &bridge_dests[i];
	if (!d)
		d = &bridge_dests[bridge_dest_cursor++ % BRIDGE_DEST_COUNT];
	snprintf(d->host, sizeof(d->host), "%s", host);
	d->port = f->port;
	d->addr = f->peer;
	d->len = f->peer_len;
	d->used = 1;
	pthread_mutex_unlock(&bridge_lock);
}

/* Where to send a request of the proxy's own for host:port: the server the
 * app reached for that host and port; for another port, the same server on
 * that port. 0, or -1 when the host was never seen. */
static int bridge_dest_find(const char *host, int port, struct sockaddr_storage *out,
			    socklen_t *len)
{
	int rc = -1, same_port = 0;
	pthread_mutex_lock(&bridge_lock);
	for (unsigned i = 0; i < BRIDGE_DEST_COUNT && !same_port; i++) {
		const struct bridge_dest *d = &bridge_dests[i];
		if (!d->used || strcasecmp(d->host, host))
			continue;
		*out = d->addr;
		*len = d->len;
		same_port = d->port == port;
		rc = 0;
	}
	pthread_mutex_unlock(&bridge_lock);
	if (rc == 0 && !same_port) {
		if (out->ss_family == AF_INET)
			((struct sockaddr_in *)out)->sin_port = htons((uint16_t)port);
		else if (out->ss_family == AF_INET6)
			((struct sockaddr_in6 *)out)->sin6_port = htons((uint16_t)port);
	}
	return rc;
}

enum bridge_match_kind {
	MATCH_NONE = 0,          /* the proxy's own request */
	MATCH_PENDING,           /* the app request it is (fid, n) */
	MATCH_DUPLICATE,         /* a second copy of a delivered, unanswered one */
};

/*
 * Which app request is this, coming back from the proxy for CONNECT host:port?
 * See the comment above struct bridge_tomb. The result is a hint: the caller
 * checks, under the flow lock, that the request is still PENDING.
 */
static enum bridge_match_kind bridge_match(const char *host, int port, const char *req,
					   size_t len, uint64_t *fid, uint64_t *n)
{
	struct bridge_flow **flows = NULL;
	size_t count = 0, cap = 0;
	uint64_t best_exact = UINT64_MAX, best_line = UINT64_MAX;
	uint64_t exact_f = 0, exact_n = 0, line_f = 0, line_n = 0;
	int dup = 0;

	/* references first: a flow lock is never taken under bridge_lock */
	pthread_mutex_lock(&bridge_lock);
	for (struct bridge_flow *f = bridge_flows; f; f = f->next) {
		if (count == cap) {
			size_t nc = cap ? cap * 2 : 16;
			struct bridge_flow **p = realloc(flows, nc * sizeof(*p));
			if (!p)
				break;
			flows = p;
			cap = nc;
		}
		f->refs++;
		flows[count++] = f;
	}
	pthread_mutex_unlock(&bridge_lock);

	for (size_t k = 0; k < count; k++) {
		struct bridge_flow *f = flows[k];
		pthread_mutex_lock(&f->lock);
		for (size_t i = 0; f->alive && f->port == port && i < BRIDGE_MSG_RING; i++) {
			const struct bridge_msg *m = &f->msgs[i];
			if (m->state == MSG_FREE || !m->handed || m->answered || !m->req.len ||
			    strcasecmp(m->host, host))
				continue;
			int exact = m->req.len == len && !memcmp(m->req.p, req, len);
			if (m->state == MSG_DELIVERED && exact)
				dup = 1;
			if (m->state != MSG_PENDING)
				continue;
			if (exact && m->seq < best_exact) {
				best_exact = m->seq;
				exact_f = f->id;
				exact_n = m->n;
			} else if (!exact && m->seq < best_line &&
				   bridge_same_line(m->req.p, m->req.len, req, len)) {
				best_line = m->seq;
				line_f = f->id;
				line_n = m->n;
			}
		}
		pthread_mutex_unlock(&f->lock);
		flow_put(f);
	}
	free(flows);

	if (best_exact != UINT64_MAX) {
		*fid = exact_f;
		*n = exact_n;
		return MATCH_PENDING;
	}
	if (dup)
		return MATCH_DUPLICATE;
	/* the same start line only: an app request edited in the proxy, unless
	 * it is byte for byte one the app abandoned (a search suggestion given
	 * up for the next one as the user types: the next one is not it) */
	if (best_line != UINT64_MAX && !bridge_tomb_exact(host, port, req, len)) {
		*fid = line_f;
		*n = line_n;
		return MATCH_PENDING;
	}
	return MATCH_NONE;
}

/*
 * Register one complete HTTP/1.1 request of the app (for HTTP/2, the stream
 * already rendered as HTTP/1.1) as PENDING and queue it for the proxy, as it
 * is. Called with f->lock held. Returns 0, or -1 when it cannot be queued.
 */
static int bridge_new_msg(struct bridge_flow *f, const char *req, size_t total,
			  size_t head_len, int is_head, const char *method, int32_t app_stream)
{
	(void)head_len;
	/* The app gave up on a request and asks for the very same one again
	 * (an image scrolled out and back, a suggestion typed again) while the
	 * copy it gave up on is still in the proxy: that copy serves the new
	 * request. The proxy sees it once, the server gets it once, and nothing
	 * is refused. */
	for (size_t i = 0; f->h2 && app_stream && i < BRIDGE_MSG_RING; i++) {
		struct bridge_msg *m = &f->msgs[i];
		/* in the proxy, or on its way there right now */
		if (m->state != MSG_ABANDONED || !(m->front || m->sending) ||
		    m->answered || m->pumping || m->req.len != total || memcmp(m->req.p, req, total))
			continue;
		m->state = MSG_PENDING;
		m->app_stream = app_stream;
		m->is_head = is_head;
		m->revived = 1;
		bridge_tomb_take(m->host, f->port, req, total);
		bridge_log("[bridge] %llu.%llu: asked for again by the app (stream %d): the copy "
			   "still in the proxy serves it", (unsigned long long)f->id,
			   (unsigned long long)m->n, (int)app_stream);
		return 0;
	}
	struct bridge_msg *slot = &f->msgs[f->next_msg % BRIDGE_MSG_RING];
	if (slot->state == MSG_PENDING || slot->front || slot->sending || slot->pumping)
		return -1;   /* 256 requests waiting (or one still streaming) on one connection */

	dbuf_free(&slot->req);
	dbuf_free(&slot->resp);
	if (dbuf_put(&slot->req, req, total) != 0)
		return -1;
	/* The host the proxy is told: the Host header (with Encrypted Client
	 * Hello the SNI on the wire is only the provider's public name), else
	 * the SNI, else what the app dialled */
	char rhost[256];
	const char *sni = tls_splice_sni(f->s);
	bridge_request_host(req, total, rhost, sizeof(rhost));
	snprintf(slot->host, sizeof(slot->host), "%s",
		 rhost[0] ? rhost : sni && *sni ? sni : f->authority);
	slot->handed = 0;
	slot->seq = 0;
	bridge_dest_add(f, slot->host);

	slot->n = f->next_msg++;
	slot->state = MSG_PENDING;
	slot->is_head = is_head;
	slot->app_stream = app_stream;
	slot->srv_stream = 0;
	slot->resp_state = 0;
	slot->srv_why = NULL;
	slot->revived = 0;
	slot->resends = 0;
	slot->sending = 0;
	slot->answered = 0;
	slot->lost = 0;
	slot->front_in.len = 0;
	dbuf_free(&slot->answer);
	slot->headed_ms = 0;
	slot->sstate = 0;
	slot->src = SRC_UNDECIDED;
	slot->dbegun = 0;
	slot->stream_ms = 0;
	slot->done_ms = 0;
	slot->fstream = 0;
	slot->fkeep = 0;
	dbuf_free(&slot->up_chunk);
	dbuf_free(&slot->strailers);
	dbuf_free(&slot->tnames);
	dbuf_free(&slot->dhead);
	dbuf_free(&slot->dbody);
	bridge_count(&bridge_stats.requests);
	char qhost[256], qpath[512];
	bridge_request_host(req, total, qhost, sizeof(qhost));
	bridge_request_path(req, total, qpath, sizeof(qpath));
	bridge_log("[bridge] %llu.%llu %s %s%s queued for the proxy%s", (unsigned long long)f->id,
		   (unsigned long long)slot->n, method, qhost[0] ? qhost : f->authority, qpath,
		   app_stream ? " (HTTP/2)" : "");
	return 0;
}

/*
 * Not HTTP/1.x: the connection is relayed without the proxy from now on (or
 * closed under strict). Whatever either side sent meanwhile goes on: the app's
 * bytes to the server, and the server's — a protocol whose server speaks first
 * — to the app, which would otherwise wait for them forever.
 * Called with f->lock held.
 */
static void bridge_go_bypass(struct bridge_flow *f, const char *why)
{
	if (bridge_cfg.strict) {
		bridge_log("[bridge] %llu: %s, closed (strict)", (unsigned long long)f->id, why);
		f->fail = 1;
		return;
	}
	bridge_log("[bridge] %llu: %s, relayed without the proxy", (unsigned long long)f->id, why);
	bridge_count(&bridge_stats.bypassed);
	f->bypass = 1;
	if (f->c2s.len)
		tls_splice_send(f->s, SPLICE_C2S, TLS_CT_APPLICATION_DATA,
				(const uint8_t *)f->c2s.p, f->c2s.len);
	f->c2s.len = 0;
	if (f->resp.len && bridge_seal_to_app(f, TLS_CT_APPLICATION_DATA, f->resp.p, f->resp.len) != 0)
		f->fail = 1;
	f->resp.len = 0;
}

/* Could these server bytes, sent before the app said anything, be HTTP/2's
 * SETTINGS (a server may speak first, the app's preface follows)? */
static int bridge_h2_settings_first(const char *p, size_t n)
{
	const uint8_t *u = (const uint8_t *)p;
	/* frame header: length (24 bits, 6 bytes per setting), type 4, flags,
	 * stream 0; whatever is there so far has to fit */
	if (n >= 3) {
		uint32_t len = (uint32_t)u[0] << 16 | (uint32_t)u[1] << 8 | u[2];
		if (len % 6 || len > 16384)
			return 0;
	}
	if (n >= 4 && u[3] != 0x04)
		return 0;
	for (size_t i = 5; i < n && i < 9; i++)
		if (u[i] & (i == 5 ? 0x7f : 0xff))
			return 0;
	return 1;
}

/* App plaintext: cut it into requests, tag each, queue them for the proxy. */
static void bridge_app_data(struct bridge_flow *f, const uint8_t *b, size_t n)
{
	if (f->ws) {
		/* the other protocol's bytes, for the proxy as they are */
		if (dbuf_put(&f->ws_out, b, n) != 0)
			f->fail = 1;
		return;
	}
	if (f->h2) {
		if (bridge_h2_app_data(f, b, n) != 0)
			f->fail = 1;
		return;
	}
	if (!f->bypass && f->next_msg == 0 && f->c2s.len == 0 && bridge_h2_detect(b, n)) {
		/* HTTP/2 connection preface: terminate HTTP/2 on both legs */
		f->h2 = bridge_h2_new(f);
		if (!f->h2 || bridge_h2_app_data(f, b, n) != 0)
			f->fail = 1;
		return;
	}
	if (f->bypass) {
		tls_splice_send(f->s, SPLICE_C2S, TLS_CT_APPLICATION_DATA, b, n);
		return;
	}
	if (dbuf_put(&f->c2s, b, n) != 0) {
		f->fail = 1;
		return;
	}

	for (;;) {
		struct h1_info info;
		enum h1_result r = h1_frame(f->c2s.p, f->c2s.len, H1_REQUEST, 0, &info);
		if (r == H1_INCOMPLETE)
			return;
		if (r != H1_COMPLETE || info.total > BRIDGE_MAX_MESSAGE) {
			/* Not something that can be framed. Never sent twice either:
			 * relayed once without the proxy, or not at all under strict. */
			bridge_go_bypass(f, "not HTTP/1.x (another protocol over TLS?)");
			return;
		}

		if (bridge_new_msg(f, f->c2s.p, info.total, info.head_len, info.is_head,
				   info.method, 0) != 0) {
			f->fail = 1;
			return;
		}
		dbuf_drop(&f->c2s, info.total);
	}
}

static void bridge_plaintext(void *user, enum splice_dir dir, uint8_t inner,
			     const uint8_t *b, size_t n)
{
	struct bridge_flow *f = user;

	if (dir == SPLICE_C2S) {
		if (inner == TLS_CT_APPLICATION_DATA) {
			bridge_app_data(f, b, n);
			return;
		}
		/* An alert from the app ends its interest in what is pending */
		if (inner == TLS_CT_ALERT)
			bridge_settle_pending(f, MSG_ABANDONED);
		/* alerts and post-handshake messages keep the session coherent */
		tls_splice_send(f->s, SPLICE_C2S, inner, b, n);
		return;
	}

	/* server -> app */
	if (inner == TLS_CT_APPLICATION_DATA && f->h2) {
		if (bridge_h2_server_data(f, b, n) != 0)
			f->fail = 1;
		pthread_cond_broadcast(&f->cond);
		return;
	}
	if (inner != TLS_CT_APPLICATION_DATA || f->bypass) {
		/* NewSessionTicket, KeyUpdate, alerts; or a bypassed flow */
		tls_splice_send(f->s, SPLICE_S2C, inner, b, n);
		return;
	}
	if (dbuf_put(&f->resp, b, n) != 0)
		f->fail = 1;
	if (!f->ws && f->next_msg == 0 && f->resp.len) {
		/* The server speaks before any request: an HTTP/1.1 server only
		 * answers, so unless this is HTTP/2's SETTINGS ahead of the app's
		 * preface, it is another protocol, and the app may be waiting for
		 * exactly these bytes. */
		struct h1_info info;
		if (h1_frame(f->resp.p, f->resp.len, H1_RESPONSE, 0, &info) == H1_INVALID &&
		    !bridge_h2_settings_first(f->resp.p, f->resp.len))
			bridge_go_bypass(f, "the server speaks first, not HTTP");
	}
	pthread_cond_broadcast(&f->cond);
	bridge_ws_wake(f);
}

/* ---- FRONT: the proxy's answers to the app ----------------------------- */

static int bridge_seal_to_app(struct bridge_flow *f, uint8_t inner, const void *b, size_t n)
{
	if (!tls_splice_keyed(f->s, SPLICE_S2C) && tls_splice_prime(f->s, SPLICE_S2C) != 0) {
		bridge_log("[bridge] %llu: server key unknown, cannot answer the app",
			   (unsigned long long)f->id);
		return -1;
	}
	return tls_splice_send(f->s, SPLICE_S2C, inner, b, n);
}

/*
 * An answer to the app as it comes, from the proxy (FRONT) or from the server
 * (SRC_DIRECT). On HTTP/1.1 the app gets the bytes as they are framed by
 * whoever sends them: the head, then raw body bytes. On HTTP/2 the head opens
 * the stream, the payload follows in DATA frames, the trailers end it.
 * Called with f->lock held.
 */
static void bridge_sink_begin(struct bridge_flow *f, struct bridge_msg *m, const char *head,
			      size_t len)
{
	int rc = f->h2 ? bridge_h2_app_stream_begin(f, m, head, len) :
			 bridge_seal_to_app(f, TLS_CT_APPLICATION_DATA, head, len);
	if (rc != 0)
		f->fail = 1;
}

/* HTTP/2: payload; HTTP/1.1: body bytes as framed */
static void bridge_sink_data(struct bridge_flow *f, struct bridge_msg *m, const char *p, size_t n)
{
	if (!n)
		return;
	int rc = f->h2 ? bridge_h2_app_stream_data(f, m, p, n) :
			 bridge_seal_to_app(f, TLS_CT_APPLICATION_DATA, p, n);
	if (rc != 0)
		f->fail = 1;
}

/* The end: HTTP/1.1 had it in its framing already */
static void bridge_sink_end(struct bridge_flow *f, struct bridge_msg *m, const char *trailers,
			    size_t tlen)
{
	if (f->h2 && bridge_h2_app_stream_end(f, m, trailers, tlen) != 0)
		f->fail = 1;
}

/* Cut short: an HTTP/2 stream is reset; an HTTP/1.1 connection cannot carry
 * anything after a truncated answer and is torn down */
static void bridge_sink_abort(struct bridge_flow *f, struct bridge_msg *m)
{
	if (f->h2)
		bridge_h2_app_stream_abort(f, m);
	else
		f->fail = 1;
}

struct bridge_collect {
	struct dbuf data, trailers;
};

static void bridge_collect_data(void *u, const char *p, size_t n)
{
	dbuf_put(&((struct bridge_collect *)u)->data, p, n);
}

static void bridge_collect_trailers(void *u, const char *p, size_t n)
{
	dbuf_put(&((struct bridge_collect *)u)->trailers, p, n);
}

/*
 * The proxy's answer to m, passed to the app as it comes (m->fstream): what
 * is in m->front_in now. Called with f->lock held.
 */
static void bridge_front_stream(struct bridge_flow *f, struct bridge_msg *m, int closed)
{
	struct bridge_collect c = { { 0 }, { 0 } };
	long used = h1_body_feed(&m->fbody, m->front_in.p, m->front_in.len,
				 f->h2 ? bridge_collect_data : NULL, bridge_collect_trailers, &c);
	int done = 0;

	if (used < 0) {
		bridge_log("[bridge] %llu.%llu: the proxy's streamed answer is not framed right, cut",
			   (unsigned long long)f->id, (unsigned long long)m->n);
		closed = 1;
	} else {
		if (f->h2)
			bridge_sink_data(f, m, c.data.p, c.data.len);
		else
			bridge_sink_data(f, m, m->front_in.p, (size_t)used);
		dbuf_drop(&m->front_in, (size_t)used);
		done = m->fbody.done || (closed && m->fbody.mode == H1B_CLOSE);
	}
	if (done) {
		/* an HTTP/1.1 proxy may have dropped the trailers (gRPC's status):
		 * then the server's own */
		if (!c.trailers.len && m->strailers.len)
			dbuf_put(&c.trailers, m->strailers.p, m->strailers.len);
		bridge_sink_end(f, m, c.trailers.p, c.trailers.len);
		bridge_log("[bridge] %llu.%llu: streamed answer ended", (unsigned long long)f->id,
			   (unsigned long long)m->n);
	} else if (closed) {
		bridge_log("[bridge] %llu.%llu: the proxy cut the streamed answer",
			   (unsigned long long)f->id, (unsigned long long)m->n);
		bridge_sink_abort(f, m);
	}
	if (done || closed) {
		m->fstream = 0;
		m->answered = 1;
		dbuf_free(&m->req);
		dbuf_free(&m->answer);
		bridge_front_park(f, m, done && !closed && m->fkeep && m->fbody.mode != H1B_CLOSE);
		dbuf_free(&m->front_in);
	}
	dbuf_free(&c.data);
	dbuf_free(&c.trailers);
}

/* Give the app the server's own answer to m (the proxy saw it, but its
 * connection to us died before it could pass it on). Called with f->lock held. */
static void bridge_answer_from_upstream(struct bridge_flow *f, struct bridge_msg *m,
					const char *resp, size_t len)
{
	bridge_log("[bridge] %llu.%llu: answered with the server's response (the proxy "
		   "connection was gone)", (unsigned long long)f->id, (unsigned long long)m->n);
	int rc = f->h2 ? bridge_h2_app_response(f, m, resp, len) :
			 bridge_seal_to_app(f, TLS_CT_APPLICATION_DATA, resp, len);
	if (rc != 0)
		f->fail = 1;
	m->answered = 1;
	m->lost = 0;
	dbuf_free(&m->req);
	dbuf_free(&m->answer);
}

/* A request delivered and still waiting for its answer, byte for byte the
 * same as m. Called with f->lock held. */
static struct bridge_msg *bridge_twin(struct bridge_flow *f, const struct bridge_msg *m)
{
	if (!m->req.len)
		return NULL;
	for (size_t i = 0; i < BRIDGE_MSG_RING; i++) {
		struct bridge_msg *t = &f->msgs[i];
		if (t != m && t->state == MSG_DELIVERED && !t->answered && !t->sstate &&
		    !t->lost && t->req.len == m->req.len && !memcmp(t->req.p, m->req.p, m->req.len))
			return t;
	}
	return NULL;
}

/* An identical request the app abandoned, whose copy may be delivered as m */
static int bridge_abandoned_twin(struct bridge_flow *f, const struct bridge_msg *m)
{
	if (!m->req.len)
		return 0;
	for (size_t i = 0; i < BRIDGE_MSG_RING; i++) {
		const struct bridge_msg *t = &f->msgs[i];
		if (t != m && t->state == MSG_ABANDONED && !t->answered && t->front &&
		    t->req.len == m->req.len && !memcmp(t->req.p, m->req.p, m->req.len))
			return 1;
	}
	return 0;
}

/*
 * What the proxy sent back on m's connection: its answer, delivered to the app,
 * after which the connection is closed. Called with f->lock held.
 */
static void bridge_front_answer(struct bridge_flow *f, struct bridge_msg *m, int closed)
{
	if (m->src == SRC_DIRECT) {
		/* the app has it from the server: what the proxy sends now only
		 * completes its own history */
		m->front_in.len = 0;
		return;
	}
	if (m->fstream) {
		bridge_front_stream(f, m, closed);
		return;
	}
	while (m->front_in.len) {
		struct h1_info info;
		enum h1_result r = h1_frame(m->front_in.p, m->front_in.len, H1_RESPONSE,
					    m->is_head, &info);
		size_t take;

		if ((r == H1_INCOMPLETE || (r == H1_UNTIL_CLOSE && !closed)) && info.head_len &&
		    m->sstate && info.status / 100 != 1) {
			/* UPSTREAM streams this answer and the proxy lets it through
			 * as it comes: so does the app */
			m->src = SRC_PROXY;
			m->fstream = 1;
			m->fkeep = !bridge_head_close(m->front_in.p, info.head_len);
			h1_body_start(&m->fbody, r, &info);
			bridge_log("[bridge] %llu.%llu: the proxy passes the streamed answer on, "
				   "so does ePtracer", (unsigned long long)f->id, (unsigned long long)m->n);
			bridge_sink_begin(f, m, m->front_in.p, info.head_len);
			dbuf_drop(&m->front_in, info.head_len);
			pthread_cond_broadcast(&f->cond);   /* the pump stops keeping a copy */
			bridge_front_stream(f, m, closed);
			return;
		}
		if (r == H1_INCOMPLETE || (r == H1_UNTIL_CLOSE && !closed))
			return;
		if (m->src == SRC_UNDECIDED && info.status / 100 != 1)
			m->src = SRC_PROXY;
		if (r == H1_INVALID) {
			f->fail = 1;   /* the proxy speaks something else */
			return;
		}
		take = r == H1_COMPLETE ? info.total : m->front_in.len;

		int interim = r == H1_COMPLETE && info.status / 100 == 1 && info.status != 101;
		/* a complete answer on a connection the proxy keeps open: reusable */
		int keep = r == H1_COMPLETE && !closed &&
			   !bridge_head_close(m->front_in.p, info.head_len);
		if (!interim && m->revived && m->state == MSG_PENDING && info.status == 410 &&
		    memmem(m->front_in.p, take, "ePtracer: ", 10)) {
			/* its copy was refused as abandoned just before the app asked
			 * for it again: it never reached the server, so it goes to the
			 * proxy once more */
			bridge_log("[bridge] %llu.%llu: its copy was refused as abandoned before the "
				   "app asked again: sent to the proxy once more",
				   (unsigned long long)f->id, (unsigned long long)m->n);
			dbuf_drop(&m->front_in, take);
			m->revived = 0;
			bridge_front_park(f, m, keep);
			return;
		}
		if (!interim && m->state == MSG_PENDING) {
			/* answered without ever reaching UPSTREAM: dropped in the
			 * proxy, or refused there. It can never be delivered now. */
			m->state = MSG_DROPPED;
			bridge_count(&bridge_stats.dropped_by_proxy);
			bridge_log("[bridge] %llu.%llu dropped: the proxy answered the app itself",
				   (unsigned long long)f->id, (unsigned long long)m->n);
		}
		/* Twins: the app gave up on m and sent the very same request again
		 * (to). The proxy's copy of m came back first and was delivered as
		 * to, the one still waiting: its answer comes back here, and belongs
		 * to to. The copy of to, refused as a duplicate, then finds to
		 * answered and is not passed on. */
		if (!interim && f->h2 && m->state == MSG_DELIVERED && !m->answered &&
		    info.status == 409 && bridge_abandoned_twin(f, m) &&
		    memmem(m->front_in.p, take, BRIDGE_DUP_TEXT, sizeof(BRIDGE_DUP_TEXT) - 1)) {
			/* m's own copy, refused as the duplicate of its twin's: m's
			 * answer comes back on the twin's way, not this 409 */
			bridge_log("[bridge] %llu.%llu: its copy was refused as a duplicate; the "
				   "answer comes with its abandoned twin's", (unsigned long long)f->id,
				   (unsigned long long)m->n);
			dbuf_drop(&m->front_in, take);
			bridge_front_park(f, m, keep);
			return;
		}
		struct bridge_msg *to = m;
		if (!interim && m->state == MSG_ABANDONED && f->h2 && !m->answered &&
		    !((info.status == 409 || info.status == 410) &&
		      memmem(m->front_in.p, take, "ePtracer: ", 10))) {
			struct bridge_msg *t = bridge_twin(f, m);
			if (t) {
				bridge_log("[bridge] %llu.%llu: answer of its identical twin %llu.%llu "
					   "(the app had abandoned that one)",
					   (unsigned long long)f->id, (unsigned long long)t->n,
					   (unsigned long long)f->id, (unsigned long long)m->n);
				to = t;
			}
		}
		int rc = 0;
		if (!to->answered)
			rc = f->h2 ? bridge_h2_app_response(f, to, m->front_in.p, take) :
				     bridge_seal_to_app(f, TLS_CT_APPLICATION_DATA, m->front_in.p, take);
		if (rc != 0) {
			f->fail = 1;
			return;
		}
		dbuf_drop(&m->front_in, take);
		if (interim)
			continue;

		if (to != m) {
			to->answered = 1;
			dbuf_free(&to->req);
			dbuf_free(&to->answer);
		}
		m->answered = 1;
		dbuf_free(&m->req);   /* answered: never sent again */
		dbuf_free(&m->answer);
		if (r == H1_COMPLETE && info.status == 101 && f->ws) {
			/* this connection now carries the other protocol, both ways */
			f->ws_front = 1;
			f->front = m->front;
			m->front = NULL;
			if (m->front_in.len &&
			    bridge_seal_to_app(f, TLS_CT_APPLICATION_DATA, m->front_in.p, m->front_in.len) != 0)
				f->fail = 1;
			dbuf_free(&m->front_in);
			return;
		}
		bridge_front_park(f, m, keep);
		dbuf_free(&m->front_in);
		return;
	}
}

/*
 * The proxy closed m's connection without answering. Delivered: the app gets
 * the server's answer, now or when it comes. Not delivered: sent again after
 * BRIDGE_RESEND_GRACE_MS, unless the proxy forwards it meanwhile (should it
 * forward a second copy, UPSTREAM refuses it). Out of retries: a 502.
 * Called with f->lock held.
 */
static void bridge_front_lost(struct bridge_flow *f, struct bridge_msg *m)
{
	static const char lost[] =
		"HTTP/1.1 502 Bad Gateway\r\ncontent-type: text/plain\r\ncontent-length: 59\r\n\r\n"
		"ePtracer: the proxy closed the connection before answering\n";

	proxy_front_close(m->front);
	m->front = NULL;
	dbuf_free(&m->front_in);

	if (m->src == SRC_DIRECT)
		return;   /* the app is answered from the server */
	if (m->sstate && m->src == SRC_UNDECIDED) {
		if (m->pumping) {
			/* the answer is being streamed and the proxy will never pass
			 * it on now: the app gets it from the server (bridge_pump()) */
			m->src = SRC_DIRECT;
			pthread_cond_broadcast(&f->cond);
			return;
		}
		/* streamed to its end, then the proxy went away with it: no copy
		 * was kept, the app cannot have it */
		bridge_log("[bridge] %llu.%llu: the proxy closed the connection before passing "
			   "the streamed answer on", (unsigned long long)f->id, (unsigned long long)m->n);
		bridge_sink_abort(f, m);
		m->answered = 1;
		dbuf_free(&m->req);
		return;
	}
	if (m->state == MSG_DELIVERED) {
		if (m->answer.len)
			bridge_answer_from_upstream(f, m, m->answer.p, m->answer.len);
		else
			m->lost = 1;   /* UPSTREAM hands the answer over when it comes */
		return;
	}
	if (m->state == MSG_PENDING && m->req.len && m->resends < 3) {
		m->lost = 1;
		m->lost_ms = bridge_now_ms();
		return;
	}
	if (m->state == MSG_PENDING) {
		m->state = MSG_DROPPED;
		bridge_count(&bridge_stats.dropped_by_proxy);
	}
	bridge_log("[bridge] %llu.%llu: the proxy closed the connection before answering",
		   (unsigned long long)f->id, (unsigned long long)m->n);
	int rc = f->h2 ? bridge_h2_app_response(f, m, lost, sizeof(lost) - 1) :
			 bridge_seal_to_app(f, TLS_CT_APPLICATION_DATA, lost, sizeof(lost) - 1);
	if (rc != 0)
		f->fail = 1;
	m->answered = 1;
	dbuf_free(&m->req);
}

/* ---- the flow thread --------------------------------------------------- */

/*
 * The host a request is for, as the proxy should see it: its Host header (for
 * HTTP/2, :authority rendered as host), not the SNI seen on the wire — with
 * Encrypted Client Hello that is only the provider's public name
 * (cloudflare-ech.com), the real one travels encrypted.
 */
static void bridge_request_host(const char *req, size_t len, char *out, size_t cap)
{
	struct h1_info info;
	out[0] = '\0';
	if (h1_frame(req, len, H1_REQUEST, 0, &info) != H1_COMPLETE)
		return;
	for (size_t i = 0; i + 6 < info.head_len; i++) {
		if (req[i] != '\n' || strncasecmp(req + i + 1, "host:", 5) != 0)
			continue;
		const char *v = req + i + 6, *end = req + info.head_len;
		while (v < end && (*v == ' ' || *v == '\t'))
			v++;
		const char *e = v;
		while (e < end && *e != '\r' && *e != ':' && *e != ' ')
			e++;   /* without any :port, the CONNECT carries the port */
		size_t n = (size_t)(e - v) < cap - 1 ? (size_t)(e - v) : cap - 1;
		memcpy(out, v, n);
		out[n] = '\0';
		return;
	}
}

/* The request target (origin-form path or absolute-form URI) from the start
 * line "METHOD SP TARGET SP VERSION", for diagnostics only. */
static void bridge_request_path(const char *req, size_t len, char *out, size_t cap)
{
	out[0] = '\0';
	size_t i = 0;
	while (i < len && req[i] != ' ' && req[i] != '\r' && req[i] != '\n')
		i++;                       /* skip METHOD */
	while (i < len && req[i] == ' ')
		i++;                       /* skip the space(s) */
	size_t start = i;
	while (i < len && req[i] != ' ' && req[i] != '\r' && req[i] != '\n')
		i++;                       /* TARGET */
	/* for the log: a long target (a map tile, a signed URL) would push the
	 * end of the line, what happened to it, past the logger's limit */
	size_t max = cap - 1 < BRIDGE_LOG_PATH ? cap - 1 : BRIDGE_LOG_PATH;
	size_t n = i - start;
	if (n > max && max > 3) {
		memcpy(out, req + start, max - 3);
		memcpy(out + max - 3, "...", 4);
		return;
	}
	memcpy(out, req + start, n < cap - 1 ? n : cap - 1);
	out[n < cap - 1 ? n : cap - 1] = '\0';
}

/* Is an idle connection to the proxy still usable? Reading it consumes a
 * late TLS record (a session ticket); anything else means it is gone. */
static int bridge_front_usable(struct proxy_front *pf)
{
	struct pollfd p = { proxy_front_fd(pf), POLLIN, 0 };
	if (proxy_front_pending(pf) > 0)
		return 0;   /* bytes nobody asked for */
	if (poll(&p, 1, 0) <= 0)
		return 1;
	char c;
	return proxy_front_read(pf, &c, 1) == PROXY_FRONT_AGAIN;
}

/* An idle connection to the proxy for host, or NULL. Flow thread only. */
static struct proxy_front *bridge_front_reuse(struct bridge_flow *f, const char *host)
{
	struct proxy_front *pf = NULL;
	pthread_mutex_lock(&f->lock);
	for (int i = f->nidle - 1; i >= 0 && !pf; i--) {
		if (strcasecmp(f->idle[i].host, host))
			continue;
		pf = f->idle[i].pf;
		f->idle[i] = f->idle[--f->nidle];
	}
	pthread_mutex_unlock(&f->lock);
	if (pf && !bridge_front_usable(pf)) {
		proxy_front_close(pf);
		pf = NULL;
	}
	return pf;
}

/* Keep m's connection for the next request to the same host, or close it.
 * Called with f->lock held, once m's answer is complete. */
static void bridge_front_park(struct bridge_flow *f, struct bridge_msg *m, int keep)
{
	if (keep && f->alive && f->nidle < BRIDGE_FRONT_PARALLEL && !m->front_in.len) {
		f->idle[f->nidle].pf = m->front;
		memcpy(f->idle[f->nidle].host, m->host, sizeof(f->idle[f->nidle].host));
		f->nidle++;
	} else {
		proxy_front_close(m->front);
	}
	m->front = NULL;
}

/* Does the head of a message carry "Connection: close"? */
static int bridge_head_close(const char *p, size_t head_len)
{
	for (size_t i = 0; i + 12 < head_len; i++) {
		if (p[i] != '\n' || strncasecmp(p + i + 1, "connection:", 11) != 0)
			continue;
		const char *v = p + i + 12, *end = p + head_len;
		for (; v + 5 <= end && *v != '\r'; v++)
			if (!strncasecmp(v, "close", 5))
				return 1;
	}
	return 0;
}

static struct proxy_front *bridge_front_connect(struct bridge_flow *f, const char *host)
{
	struct proxy_bridge_cfg pc;
	struct proxy_front *pf = bridge_front_reuse(f, host);

	if (pf)
		return pf;
	memset(&pc, 0, sizeof(pc));
	snprintf(pc.proxy_host, sizeof(pc.proxy_host), "%s", bridge_cfg.proxy_host);
	pc.proxy_port = bridge_cfg.proxy_port;
	snprintf(pc.ca_file, sizeof(pc.ca_file), "%s", bridge_cfg.proxy_ca);
	/* the real host and port: that is all the proxy's history shows */
	if (proxy_front_open(&pc, host, f->port, &pf) != 0) {
		bridge_log("[bridge] %llu: proxy %s:%d unreachable (%s), connection closed",
			   (unsigned long long)f->id, bridge_cfg.proxy_host, bridge_cfg.proxy_port,
			   proxy_bridge_last_error());
		return NULL;
	}
	bridge_nodelay(proxy_front_fd(pf));
	proxy_front_set_nonblocking(pf);
	return pf;
}

/* Is m settled as far as the proxy is concerned? */
static int bridge_msg_settled(const struct bridge_msg *m)
{
	return !m || (!m->front && !m->sending && (m->answered || m->state != MSG_PENDING));
}

/*
 * Hand the requests waiting for the proxy over, each on a new connection, as
 * many at once as the protocol allows. Requests the app gave up on while they
 * waited are skipped: the proxy never sees them. Flow thread only.
 */
static int bridge_flush_front(struct bridge_flow *f)
{
	if (f->ws) {
		struct dbuf out;
		pthread_mutex_lock(&f->lock);
		out = f->ws_out;
		memset(&f->ws_out, 0, sizeof(f->ws_out));
		pthread_mutex_unlock(&f->lock);
		int rc = !out.len || (f->front && proxy_front_write(f->front, out.p, out.len) == (long)out.len) ?
			 0 : -1;
		dbuf_free(&out);
		return rc;
	}

	for (;;) {
		struct dbuf out = { 0 };
		struct bridge_msg *pick = NULL;
		uint64_t n = 0;
		char host[256] = "";
		int inflight = 0, max = f->h2 ? BRIDGE_FRONT_PARALLEL : 1;
		uint64_t now = bridge_now_ms();

		pthread_mutex_lock(&f->lock);
		while (f->front_floor < f->next_msg && bridge_msg_settled(bridge_msg(f, f->front_floor)))
			f->front_floor++;
		for (uint64_t i = f->front_floor; i < f->next_msg; i++) {
			struct bridge_msg *m = bridge_msg(f, i);
			if (!m)
				continue;
			if (m->front || m->sending)
				inflight++;
			else if (!pick && m->state == MSG_PENDING && !m->answered && m->req.len &&
				 (!m->lost || now - m->lost_ms >= BRIDGE_RESEND_GRACE_MS))
				pick = m;
		}
		if (pick && inflight < max) {
			n = pick->n;
			snprintf(host, sizeof(host), "%s", pick->host);
			pick->sending = 1;
			if (pick->lost) {
				pick->lost = 0;
				pick->resends++;
				bridge_log("[bridge] %llu.%llu: never reached the server, sent to the "
					   "proxy again", (unsigned long long)f->id, (unsigned long long)n);
			}
			dbuf_put(&out, pick->req.p, pick->req.len);
		}
		pthread_mutex_unlock(&f->lock);
		if (!out.len)
			return 0;

		struct proxy_front *pf = bridge_front_connect(f, host);
		int wrote = pf && proxy_front_write(pf, out.p, out.len) == (long)out.len;
		dbuf_free(&out);

		pthread_mutex_lock(&f->lock);
		struct bridge_msg *m = bridge_msg(f, n);
		if (m) {
			m->sending = 0;
			m->front = pf;
			if (pf && !m->handed) {
				/* the proxy may have it from now on (a partial write too) */
				m->handed = 1;
				m->seq = __atomic_add_fetch(&bridge_handover_seq, 1, __ATOMIC_RELAXED);
				/* abandoned while it was on its way: a late forward is
				 * refused, as for one abandoned once in the proxy */
				if (m->state == MSG_ABANDONED && m->req.len)
					bridge_tomb_add(f, m);
			}
			if (pf && !wrote)
				bridge_front_lost(f, m);
		} else {
			proxy_front_close(pf);
		}
		pthread_mutex_unlock(&f->lock);
		if (!pf)
			return -1;   /* fail closed: the proxy never saw the request */
	}
}

static uint64_t bridge_now_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

/* Make the silent fallback visible: when a connection cannot be decrypted it is
 * relayed byte for byte and never reaches the proxy. Say so once, with why. */
static void bridge_note_opaque(struct bridge_flow *f)
{
	if (f->opaque_logged || tls_splice_state(f->s) != SPLICE_OPAQUE)
		return;
	f->opaque_logged = 1;
	bridge_log("[bridge] %llu %s: not decryptable (keys missing or unsupported "
		   "cipher), relayed opaque — NOT shown to the proxy",
		   (unsigned long long)f->id, f->authority[0] ? f->authority : "?");
}

/* The other silent case: the session is understood, but no captured secret
 * opens its records, so they are relayed unread. Say so once, with what the
 * key store holds for it, and count the flow as not shown to the proxy. */
static void bridge_note_unseen(struct bridge_flow *f)
{
	char what[160], keys[260];
	uint8_t cr[32];

	if (f->unseen_logged && !f->late_logged &&
	    tls_splice_keyed(f->s, SPLICE_C2S) && tls_splice_keyed(f->s, SPLICE_S2C)) {
		f->late_logged = 1;
		tls_splice_describe(f->s, what, sizeof(what));
		bridge_log("[bridge] %llu: the keys came late, records are opened from now on "
			   "(%s)", (unsigned long long)f->id, what);
		return;
	}
	if (f->unseen_logged || tls_splice_state(f->s) != SPLICE_ACTIVE ||
	    tls_splice_unseen(f->s) == 0)
		return;
	f->unseen_logged = 1;
	tls_splice_describe(f->s, what, sizeof(what));
	tls_keys_describe(f->pid, tls_splice_client_random(f->s, cr) ? cr : NULL,
			  keys, sizeof(keys));
	bridge_log("[bridge] %llu %s: no captured key opens its records (%s; %s): relayed "
		   "unread — NOT shown to the proxy", (unsigned long long)f->id,
		   f->authority[0] ? f->authority : "?", what, keys);
	bridge_count(&bridge_stats.bypassed);
}

int splice_bridge_run_flow(int client_fd, int server_fd, uint32_t pid,
			   const char *authority, int port)
{
	struct bridge_flow *f = calloc(1, sizeof(*f));
	if (!f) {
		close(client_fd);
		close(server_fd);
		return -1;
	}
	pthread_mutex_init(&f->lock, NULL);
	pthread_cond_init(&f->cond, NULL);
	f->alive = 1;
	f->ws_evfd = -1;
	f->client_fd = client_fd;
	f->server_fd = server_fd;
	f->pid = pid;
	f->port = port;
	snprintf(f->authority, sizeof(f->authority), "%s", authority ? authority : "");
	f->peer_len = sizeof(f->peer);
	if (getpeername(server_fd, (struct sockaddr *)&f->peer, &f->peer_len) != 0)
		f->peer_len = 0;
	bridge_nodelay(client_fd);
	bridge_nodelay(server_fd);

	struct tls_splice_hooks h = {
		.forward = bridge_forward,
		.plaintext = bridge_plaintext,
		.need_keys = bridge_need_keys,
		.user = f,
	};
	f->s = tls_splice_new(pid, 1u << SPLICE_C2S | 1u << SPLICE_S2C, &h);
	if (!f->s) {
		free(f);
		close(client_fd);
		close(server_fd);
		return -1;
	}
	tls_splice_set_policy(f->s, bridge_cfg.strict, bridge_cfg.hold_ms);

	pthread_mutex_lock(&bridge_lock);
	f->id = bridge_next_id++;
	f->refs = 1;
	f->next = bridge_flows;
	bridge_flows = f;
	bridge_stats.flows++;
	pthread_mutex_unlock(&bridge_lock);

	uint8_t buf[65536];
	int rc = 0;

	for (;;) {
		struct pollfd p[3 + BRIDGE_FRONT_PARALLEL];
		uint64_t pmsg[3 + BRIDGE_FRONT_PARALLEL];
		int np = 0, ic = -1, is = -1, iws = -1;
		p[np] = (struct pollfd){ client_fd, POLLIN, 0 }; ic = np++;
		if (!f->server_closed) { p[np] = (struct pollfd){ server_fd, POLLIN, 0 }; is = np++; }
		if (f->front) { p[np] = (struct pollfd){ proxy_front_fd(f->front), POLLIN, 0 }; iws = np++; }
		int first_front = np;
		pthread_mutex_lock(&f->lock);
		for (uint64_t i = f->front_floor; i < f->next_msg && np < (int)(sizeof(p) / sizeof(*p)); i++) {
			struct bridge_msg *m = bridge_msg(f, i);
			if (m && m->front) {
				pmsg[np] = i;
				p[np++] = (struct pollfd){ proxy_front_fd(m->front), POLLIN, 0 };
			}
		}
		pthread_mutex_unlock(&f->lock);

		/* short timeout: a request waiting out its resend grace period */
		if (poll(p, (nfds_t)np, 100) < 0) {
			if (errno == EINTR)
				continue;
			rc = -1;
			break;
		}

		if (p[ic].revents) {
			ssize_t n = read(client_fd, buf, sizeof(buf));
			if (n <= 0)
				break;   /* the app closed: pending requests are abandoned */
			pthread_mutex_lock(&f->lock);
			int r = tls_splice_feed(f->s, SPLICE_C2S, buf, (size_t)n);
			int fail = f->fail;
			bridge_note_opaque(f);
			bridge_note_unseen(f);
			pthread_mutex_unlock(&f->lock);
			if (r != 0 || fail || bridge_flush_front(f) != 0) {
				rc = -1;
				break;
			}
		}

		if (is >= 0 && p[is].revents) {
			ssize_t n = read(server_fd, buf, sizeof(buf));
			pthread_mutex_lock(&f->lock);
			int r = 0;
			if (n <= 0)
				f->server_closed = 1;
			else
				r = tls_splice_feed(f->s, SPLICE_S2C, buf, (size_t)n);
			pthread_cond_broadcast(&f->cond);
			bridge_ws_wake(f);
			int fail = f->fail;
			bridge_note_opaque(f);
			bridge_note_unseen(f);
			pthread_mutex_unlock(&f->lock);
			if (r != 0 || fail) {
				rc = -1;
				break;
			}
		}

		/* after a 101: the proxy's side of the stream, towards the app */
		if (iws >= 0 && p[iws].revents) {
			int closed = 0;
			do {
				long n = proxy_front_read(f->front, buf, sizeof(buf));
				if (n == PROXY_FRONT_AGAIN)
					break;
				if (n <= 0) {
					closed = 1;
					break;
				}
				pthread_mutex_lock(&f->lock);
				if (bridge_seal_to_app(f, TLS_CT_APPLICATION_DATA, buf, (size_t)n) != 0)
					f->fail = 1;
				pthread_mutex_unlock(&f->lock);
			} while (proxy_front_pending(f->front) > 0);
			if (closed)
				break;   /* the stream is over */
		}

		/* answers from the proxy, one connection per request */
		for (int k = first_front; k < np; k++) {
			if (!p[k].revents)
				continue;
			pthread_mutex_lock(&f->lock);
			struct bridge_msg *m = bridge_msg(f, pmsg[k]);
			struct proxy_front *pf = m ? m->front : NULL;
			pthread_mutex_unlock(&f->lock);
			if (!pf)
				continue;
			int closed = 0;
			do {
				long n = proxy_front_read(pf, buf, sizeof(buf));
				if (n == PROXY_FRONT_AGAIN)
					break;   /* a ticket or a partial record, nothing yet */
				if (n <= 0) {
					closed = 1;
					break;
				}
				dbuf_put(&m->front_in, buf, (size_t)n);
			} while (proxy_front_pending(pf) > 0);

			pthread_mutex_lock(&f->lock);
			bridge_front_answer(f, m, closed);
			if (closed && m->front)
				bridge_front_lost(f, m);
			pthread_mutex_unlock(&f->lock);
		}
		if (bridge_flush_front(f) != 0) {
			rc = -1;
			break;
		}

		pthread_mutex_lock(&f->lock);
		bridge_h2_tick(f);
		/* streamed answers the app got from the server: the proxy had time
		 * to record its copy, its connection goes */
		uint64_t now = bridge_now_ms();
		for (uint64_t i = f->front_floor; i < f->next_msg; i++) {
			struct bridge_msg *m = bridge_msg(f, i);
			/* HTTP/1.1: the app's next request waits for that connection.
			 * A stream that goes on: the proxy got its end long ago. */
			if (m && m->front && m->src == SRC_DIRECT &&
			    ((m->answered && now - m->done_ms >= (f->h2 ? BRIDGE_STREAM_LINGER_MS : 0)) ||
			     now - m->stream_ms >= BRIDGE_STREAM_FALLBACK_MS + BRIDGE_STREAM_LINGER_MS)) {
				proxy_front_close(m->front);
				m->front = NULL;
				dbuf_free(&m->front_in);
			}
		}
		int fail = f->fail;
		pthread_mutex_unlock(&f->lock);
		if (fail) {
			rc = -1;
			break;
		}
	}

	/* From here nothing pending can be delivered any more */
	pthread_mutex_lock(&f->lock);
	f->alive = 0;
	bridge_settle_pending(f, MSG_ABANDONED);
	pthread_cond_broadcast(&f->cond);
	bridge_ws_wake(f);
	pthread_mutex_unlock(&f->lock);

	proxy_front_close(f->front);
	f->front = NULL;
	for (size_t i = 0; i < BRIDGE_MSG_RING; i++) {
		proxy_front_close(f->msgs[i].front);
		f->msgs[i].front = NULL;
	}
	pthread_mutex_lock(&f->lock);
	for (int i = 0; i < f->nidle; i++)
		proxy_front_close(f->idle[i].pf);
	f->nidle = 0;
	pthread_mutex_unlock(&f->lock);
	close(client_fd);
	close(server_fd);
	flow_put(f);
	return rc;
}

/* ---- UPSTREAM: requests coming back from the proxy --------------------- */

static void bridge_reply(SSL *ssl, int status, const char *why)
{
	char resp[512];
	const char *text = status == 409 ? "Conflict" : status == 410 ? "Gone" :
			   status == 400 ? "Bad Request" : status == 504 ? "Gateway Timeout" :
			   status == 503 ? "Service Unavailable" : "Bad Gateway";
	int n = snprintf(resp, sizeof(resp),
			 "HTTP/1.1 %d %s\r\nContent-Type: text/plain\r\n"
			 "Content-Length: %zu\r\n\r\n%s\n",
			 status, text, strlen(why) + 1, why);
	SSL_write(ssl, resp, n);
}

/* Read one whole request from the proxy into *b. 1 ok, 0 closed, -1 error. */
static int bridge_read_request(SSL *ssl, struct dbuf *b, struct h1_info *info)
{
	char tmp[65536];
	for (;;) {
		if (b->len) {
			enum h1_result r = h1_frame(b->p, b->len, H1_REQUEST, 0, info);
			if (r == H1_COMPLETE)
				return 1;
			if (r != H1_INCOMPLETE)
				return -1;
		}
		int n = SSL_read(ssl, tmp, sizeof(tmp));
		if (n <= 0)
			return b->len ? -1 : 0;
		if (dbuf_put(b, tmp, (size_t)n) != 0)
			return -1;
	}
}

/* Wait for the server's answer to a delivered request and hand it back.
 * Returns 0 with the whole answer in *out, 1 when it is still coming
 * BRIDGE_STREAM_AFTER_MS after its head (to be streamed: bridge_pump()), -2
 * when nothing came in time, -1 when the server side failed.
 * Called with f->lock held; returns with it held. */
static int bridge_take_response(struct bridge_flow *f, struct bridge_msg *m, int is_head,
				struct dbuf *out)
{
	int timeout = bridge_cfg.response_timeout_ms > 0 ? bridge_cfg.response_timeout_ms :
							  BRIDGE_DEFAULT_TIMEOUT;
	uint64_t deadline = bridge_now_ms() + (uint64_t)timeout;

	for (;;) {
		if (f->h2) {
			/* HTTP/2 answers are routed by stream, not by order */
			if (m->resp_state == 1) {
				dbuf_put(out, m->resp.p, m->resp.len);
				dbuf_free(&m->resp);
				return 0;
			}
			if (m->resp_state < 0)
				return -1;
			/* m->headed_ms: set by the srv session when the head came */
			if (m->headed_ms && bridge_now_ms() - m->headed_ms >= BRIDGE_STREAM_AFTER_MS)
				return 1;
		} else if (f->resp.len) {
			struct h1_info info;
			enum h1_result r = h1_frame(f->resp.p, f->resp.len, H1_RESPONSE, is_head, &info);
			size_t take = 0;
			if (r == H1_COMPLETE)
				take = info.total;
			else if (r == H1_UNTIL_CLOSE && f->server_closed)
				take = f->resp.len;
			else if (r == H1_INVALID)
				return -1;
			if (!take && info.head_len && info.status / 100 != 1) {
				uint64_t now = bridge_now_ms();
				if (!m->headed_ms)
					m->headed_ms = now;
				else if (now - m->headed_ms >= BRIDGE_STREAM_AFTER_MS)
					return 1;
			}
			if (take) {
				dbuf_put(out, f->resp.p, take);
				dbuf_drop(&f->resp, take);
				/* an interim 1xx: the final answer follows */
				if (r == H1_COMPLETE && info.status / 100 == 1 && info.status != 101)
					continue;
				return 0;
			}
		}
		if (!f->alive || f->server_closed || (f->fail && !f->h2))
			return -1;
		uint64_t now = bridge_now_ms();
		if (now >= deadline)
			return -2;
		struct timespec ts;
		clock_gettime(CLOCK_REALTIME, &ts);
		uint64_t wait = deadline - now < 200 ? deadline - now : 200;
		ts.tv_nsec += (long)(wait * 1000000);
		ts.tv_sec += ts.tv_nsec / 1000000000;
		ts.tv_nsec %= 1000000000;
		pthread_cond_timedwait(&f->cond, &f->lock, &ts);
	}
}

static int bridge_ssl_write_all(SSL *ssl, int fd, const char *p, size_t len)
{
	while (len) {
		int n = SSL_write(ssl, p, (int)len);
		if (n > 0) {
			p += n;
			len -= (size_t)n;
			continue;
		}
		int e = SSL_get_error(ssl, n);
		struct pollfd pf = { fd, e == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT, 0 };
		if ((e != SSL_ERROR_WANT_WRITE && e != SSL_ERROR_WANT_READ) || poll(&pf, 1, 10000) <= 0)
			return -1;
	}
	return 0;
}

/* The app gets m's answer from the server from now on (SRC_DIRECT): what came
 * so far, then the rest as it comes. Called with f->lock held. */
static void bridge_pump_direct(struct bridge_flow *f, struct bridge_msg *m)
{
	if (m->dbegun)
		return;
	m->dbegun = 1;
	if (m->answered)
		return;   /* the app went away meanwhile (reset its stream) */
	bridge_count(&bridge_stats.streamed_direct);
	bridge_log("[bridge] %llu.%llu: the proxy holds the streamed answer: the app gets it "
		   "from the server, the proxy only records it", (unsigned long long)f->id,
		   (unsigned long long)m->n);
	bridge_sink_begin(f, m, m->dhead.p, m->dhead.len);
	bridge_sink_data(f, m, m->dbody.p, m->dbody.len);
	dbuf_free(&m->dbody);
}

/*
 * The server's answer to m, still coming BRIDGE_STREAM_AFTER_MS after its
 * head: passed to the proxy as it comes (HTTP/2: chunked, the trailers in the
 * last chunk; HTTP/1.1: as the server framed it). Until FRONT sees the proxy
 * pass it on, a copy is kept; if that has not happened
 * BRIDGE_STREAM_FALLBACK_MS later, or the proxy goes away first, the app gets
 * it from the server instead (bridge_pump_direct()). Runs until the answer
 * ends or the flow does.
 * Called with f->lock held, returns with it held. Returns 0 if the UPSTREAM
 * connection can carry the next request, -1 if it must close.
 */
static int bridge_pump(SSL *ssl, int fd, struct bridge_flow *f, struct bridge_msg *m)
{
	struct dbuf out = { 0 }, chunk = { 0 };
	struct h1_body body;
	int proxy_ok = 1, released = 0, ended = 0, failed = 0;

	m->sstate = 1;
	m->pumping = 1;
	m->stream_ms = bridge_now_ms();
	bridge_count(&bridge_stats.streamed);
	if (f->h2) {
		/* the head as the proxy gets it; the payload so far goes to up_chunk */
		if (bridge_h2_stream_head(f, m, &m->dhead) != 0)
			failed = 1;
	} else {
		struct h1_info info;
		enum h1_result r = h1_frame(f->resp.p, f->resp.len, H1_RESPONSE, m->is_head, &info);
		dbuf_put(&m->dhead, f->resp.p, info.head_len);
		dbuf_drop(&f->resp, info.head_len);
		h1_body_start(&body, r, &info);
	}
	{
		char path[512];
		bridge_request_path(m->req.len ? m->req.p : "", m->req.len, path, sizeof(path));
		bridge_log("[bridge] %llu.%llu %s%s: still answering after %d ms, streamed to the "
			   "proxy as it comes", (unsigned long long)f->id, (unsigned long long)m->n,
			   m->host, path, BRIDGE_STREAM_AFTER_MS);
	}
	if (!failed)
		dbuf_put(&out, m->dhead.p, m->dhead.len);

	for (;;) {
		/* to the proxy, outside the lock: it may be slow, or hold it */
		if (out.len && proxy_ok) {
			pthread_mutex_unlock(&f->lock);
			if (bridge_ssl_write_all(ssl, fd, out.p, out.len) != 0)
				proxy_ok = 0;
			pthread_mutex_lock(&f->lock);
		}
		out.len = 0;
		if (!proxy_ok && m->src == SRC_PROXY && !ended)
			failed = 1;   /* the proxy was passing it on, and is gone */
		if (!proxy_ok && m->src == SRC_UNDECIDED)
			m->src = SRC_DIRECT;
		if (m->src == SRC_UNDECIDED &&
		    bridge_now_ms() - m->stream_ms >= BRIDGE_STREAM_FALLBACK_MS)
			m->src = SRC_DIRECT;
		if (m->src == SRC_DIRECT && !m->dbegun && proxy_ok) {
			/* The proxy holds it: it records what came so far as a whole
			 * answer, and its connection is released. Fed on forever, a
			 * stream that never ends would keep it (and the proxy's slot
			 * for that host) busy for nothing; the next one would queue. */
			if (f->h2) {
				/* the chunked framing is ours: end it cleanly */
				pthread_mutex_unlock(&f->lock);
				bridge_ssl_write_all(ssl, fd, "0\r\n\r\n", 5);
				pthread_mutex_lock(&f->lock);
			}
			SSL_shutdown(ssl);
			shutdown(fd, SHUT_RDWR);
			proxy_ok = 0;
			released = 1;
		}
		if (m->src == SRC_DIRECT)
			bridge_pump_direct(f, m);
		else if (m->src == SRC_PROXY) {
			dbuf_free(&m->dhead);
			dbuf_free(&m->dbody);
		}
		if (ended || failed)
			break;

		/* what the server sent since */
		int got = 0;
		if (f->h2) {
			chunk = m->up_chunk;
			memset(&m->up_chunk, 0, sizeof(m->up_chunk));
			if (chunk.len) {
				char sz[24];
				snprintf(sz, sizeof(sz), "%zx\r\n", chunk.len);
				dbuf_put(&out, sz, strlen(sz));
				dbuf_put(&out, chunk.p, chunk.len);
				dbuf_put(&out, "\r\n", 2);
			}
			if (m->resp_state == 1) {
				dbuf_put(&out, "0\r\n", 3);
				dbuf_put(&out, m->strailers.p, m->strailers.len);
				dbuf_put(&out, "\r\n", 2);
				ended = 1;
			} else if (m->resp_state < 0) {
				failed = 1;
			}
		} else {
			long used = f->resp.len ? h1_body_feed(&body, f->resp.p, f->resp.len,
							       NULL, NULL, NULL) : 0;
			if (used < 0) {
				failed = 1;
			} else if (used) {
				dbuf_put(&chunk, f->resp.p, (size_t)used);
				dbuf_put(&out, f->resp.p, (size_t)used);
				dbuf_drop(&f->resp, (size_t)used);
			}
			if (body.done) {
				ended = 1;
			} else if (f->server_closed && !f->resp.len) {
				/* the end of a body delimited by the connection; any
				 * other body is cut short */
				if (body.mode == H1B_CLOSE)
					ended = 1;
				else
					failed = 1;
			}
		}
		if (!f->alive)
			failed = 1;
		got = chunk.len || ended || failed;

		/* to the app, if it gets it from the server; else a copy for that case */
		if (m->src == SRC_DIRECT && !m->answered) {
			bridge_sink_data(f, m, chunk.p, chunk.len);
			if (ended)
				bridge_sink_end(f, m, m->strailers.p, m->strailers.len);
			else if (failed)
				bridge_sink_abort(f, m);
			if (ended || failed) {
				m->answered = 1;
				m->done_ms = bridge_now_ms();
				dbuf_free(&m->req);
			}
		} else if (m->src == SRC_UNDECIDED && chunk.len) {
			if (dbuf_put(&m->dbody, chunk.p, chunk.len) != 0)
				m->src = SRC_DIRECT;   /* too much to keep: stop waiting */
		}
		dbuf_free(&chunk);

		if (!got && !out.len) {
			struct timespec ts;
			clock_gettime(CLOCK_REALTIME, &ts);
			ts.tv_nsec += 200 * 1000000L;
			ts.tv_sec += ts.tv_nsec / 1000000000;
			ts.tv_nsec %= 1000000000;
			pthread_cond_timedwait(&f->cond, &f->lock, &ts);
		}
	}

	if (failed) {
		bridge_log("[bridge] %llu.%llu: streamed answer cut (%s)", (unsigned long long)f->id,
			   (unsigned long long)m->n, !f->alive || m->answered ? "the app went away" :
			   !proxy_ok && !released ? "the proxy went away" : "the server side failed");
		if (f->h2) {
			if (m->resp_state == 0)
				bridge_h2_cancel_srv(f, m);
		} else if (f->alive) {
			/* HTTP/1.1: the rest of that answer would be read as the next one */
			f->fail = 1;
			shutdown(f->client_fd, SHUT_RDWR);
		}
	} else {
		bridge_log("[bridge] %llu.%llu: streamed answer ended", (unsigned long long)f->id,
			   (unsigned long long)m->n);
	}
	m->pumping = 0;
	dbuf_free(&out);
	dbuf_free(&m->dhead);
	dbuf_free(&m->dbody);
	dbuf_free(&m->up_chunk);
	return ended && proxy_ok ? 0 : -1;
}

/*
 * After the server's 101, this UPSTREAM connection is the proxy's end of the
 * server side of the stream: server bytes go to the proxy, and what the proxy
 * sends (the app's messages, as it let them through) goes into the app's
 * session towards the server. Holds a reference to f; returns when either end
 * closes, and then ends the whole connection.
 */
static void bridge_ws_relay(SSL *ssl, int fd, struct bridge_flow *f)
{
	char buf[65536];
	int fl = fcntl(fd, F_GETFL);

	if (fl >= 0)
		fcntl(fd, F_SETFL, fl | O_NONBLOCK);

	for (;;) {
		struct dbuf out;
		int done;

		pthread_mutex_lock(&f->lock);
		out = f->resp;
		memset(&f->resp, 0, sizeof(f->resp));
		done = !f->alive || f->fail || (f->server_closed && !out.len);
		pthread_mutex_unlock(&f->lock);

		int bad = out.len && bridge_ssl_write_all(ssl, fd, out.p, out.len) != 0;
		dbuf_free(&out);
		if (bad || done)
			break;

		if (!SSL_pending(ssl)) {
			struct pollfd p[2] = { { fd, POLLIN, 0 }, { f->ws_evfd, POLLIN, 0 } };
			if (poll(p, 2, 500) < 0 && errno != EINTR)
				break;
			if (p[1].revents & POLLIN) {
				uint64_t v;
				if (read(f->ws_evfd, &v, sizeof(v)) < 0) {
					/* nothing to clear */
				}
			}
			if (!(p[0].revents & (POLLIN | POLLHUP | POLLERR)))
				continue;
		}

		int closed = 0;
		for (;;) {
			int n = SSL_read(ssl, buf, sizeof(buf));
			if (n > 0) {
				pthread_mutex_lock(&f->lock);
				int r = tls_splice_send(f->s, SPLICE_C2S, TLS_CT_APPLICATION_DATA,
							(const uint8_t *)buf, (size_t)n);
				pthread_mutex_unlock(&f->lock);
				if (r != 0) {
					closed = 1;
					break;
				}
				continue;
			}
			int e = SSL_get_error(ssl, n);
			if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE)
				closed = 1;
			break;
		}
		if (closed)
			break;
	}

	/* one end of the stream is gone: so is the connection */
	pthread_mutex_lock(&f->lock);
	f->fail = 1;
	shutdown(f->client_fd, SHUT_RDWR);
	pthread_mutex_unlock(&f->lock);
	bridge_log("[bridge] %llu: switched-protocol stream ended", (unsigned long long)f->id);
}

/* A TCP connection to addr, within BRIDGE_DIRECT_TIMEOUT_MS; then blocking,
 * with the response deadline on every read and write. -1 on failure. */
static int bridge_dial(const struct sockaddr_storage *addr, socklen_t len)
{
	int fd = socket(addr->ss_family, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
	if (fd < 0)
		return -1;
	if (connect(fd, (const struct sockaddr *)addr, len) != 0) {
		struct pollfd p = { fd, POLLOUT, 0 };
		int err = 0;
		socklen_t el = sizeof(err);
		if (errno != EINPROGRESS || poll(&p, 1, BRIDGE_DIRECT_TIMEOUT_MS) <= 0 ||
		    getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el) != 0 || err) {
			close(fd);
			return -1;
		}
	}
	int fl = fcntl(fd, F_GETFL);
	if (fl >= 0)
		fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
	int ms = bridge_cfg.response_timeout_ms > 0 ? bridge_cfg.response_timeout_ms :
						      BRIDGE_DEFAULT_TIMEOUT;
	struct timeval tv = { ms / 1000, (ms % 1000) * 1000 };
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
	bridge_nodelay(fd);
	return fd;
}

/*
 * A request of the proxy's own (Repeater, Intruder, a target edited by hand):
 * no app request waits for it, so it must not travel in the app's session. It
 * goes to the same server on a TLS connection of ePtracer's own, which does
 * not verify the server (as Burp does not) and carries no client certificate.
 * The whole answer, interim responses included, lands in *out; *until_close
 * says its end was the end of the connection. 0, or -1 with *why.
 */
static int bridge_read_full(int fd, void *b, size_t n)
{
	for (size_t got = 0; got < n;) {
		ssize_t r = read(fd, (char *)b + got, n - got);
		if (r <= 0) {
			if (r < 0 && errno == EINTR)
				continue;
			return -1;
		}
		got += (size_t)r;
	}
	return 0;
}

static int bridge_read_be32(int fd, uint32_t *v)
{
	uint8_t b[4];
	if (bridge_read_full(fd, b, 4) != 0)
		return -1;
	*v = (uint32_t)b[0] << 24 | (uint32_t)b[1] << 16 | (uint32_t)b[2] << 8 | b[3];
	return 0;
}

#define BRIDGE_NETD_DNS "/dev/socket/dnsproxyd"

/*
 * Android's resolver: a static binary has no resolv.conf, the system resolves
 * through netd. This speaks its getaddrinfo command, as bionic does
 * (android_getaddrinfo_proxy()): "getaddrinfo host service flags family
 * socktype protocol netid", then a result code ("222"), then each address as
 * big-endian fields. The first address is taken. 0, or -1.
 */
static int bridge_resolve_netd(const char *host, int port, struct sockaddr_storage *out,
			       socklen_t *olen)
{
	struct sockaddr_un sa = { .sun_family = AF_UNIX };
	struct timeval tv = { 5, 0 };
	char cmd[400], code[4];
	int fd, rc = -1;

	if (strlen(host) > 255 || strpbrk(host, " ^\\"))
		return -1;
	fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -1;
	snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", BRIDGE_NETD_DNS);
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
	int n = snprintf(cmd, sizeof(cmd), "getaddrinfo %s ^ %d %d %d %d %u", host, 0, AF_UNSPEC,
			 SOCK_STREAM, 0, 0u);
	if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0 ||
	    bridge_write_all(fd, cmd, (size_t)n + 1) != 0 ||   /* the NUL ends the command */
	    bridge_read_full(fd, code, sizeof(code)) != 0 || strtol(code, NULL, 10) != 222)
		goto out;
	for (;;) {
		uint32_t more, flags, family, socktype, proto, alen, nlen;
		struct sockaddr_storage a;
		if (bridge_read_be32(fd, &more) != 0 || !more)
			break;
		if (bridge_read_be32(fd, &flags) || bridge_read_be32(fd, &family) ||
		    bridge_read_be32(fd, &socktype) || bridge_read_be32(fd, &proto) ||
		    bridge_read_be32(fd, &alen) || alen > sizeof(a) ||
		    bridge_read_full(fd, &a, alen) != 0 || bridge_read_be32(fd, &nlen) != 0)
			break;
		char skip[256];
		while (nlen) {
			uint32_t k = nlen < sizeof(skip) ? nlen : sizeof(skip);
			if (bridge_read_full(fd, skip, k) != 0)
				goto out;
			nlen -= k;
		}
		if (rc == 0 || (a.ss_family != AF_INET && a.ss_family != AF_INET6))
			continue;
		memcpy(out, &a, alen);
		*olen = alen;
		if (a.ss_family == AF_INET)
			((struct sockaddr_in *)out)->sin_port = htons((uint16_t)port);
		else
			((struct sockaddr_in6 *)out)->sin6_port = htons((uint16_t)port);
		rc = 0;
	}
out:
	close(fd);
	return rc;
}

/* The address of host: Android's resolver first where there is one (musl's
 * would look for a resolv.conf that Android does not have), else the libc's */
static int bridge_resolve(const char *host, int port, struct sockaddr_storage *out, socklen_t *olen)
{
	if (access(BRIDGE_NETD_DNS, F_OK) == 0 && bridge_resolve_netd(host, port, out, olen) == 0)
		return 0;
	struct addrinfo hints = { .ai_socktype = SOCK_STREAM }, *ai = NULL;
	char ps[8];
	snprintf(ps, sizeof(ps), "%d", port);
	if (getaddrinfo(host, ps, &hints, &ai) != 0 || !ai)
		return -1;
	memcpy(out, ai->ai_addr, ai->ai_addrlen);
	*olen = ai->ai_addrlen;
	freeaddrinfo(ai);
	return 0;
}

/*
 * Connections of ePtracer's own (the proxy's Repeater, Intruder, its browser)
 * are kept alive once answered, BRIDGE_DIRECT_POOL of them, each for
 * BRIDGE_DIRECT_IDLE_MS: the next request to the same server skips the TCP
 * and TLS handshakes, several round trips from a phone. A new connection
 * resumes the last TLS session of that server, saving one more.
 */
#define BRIDGE_DIRECT_POOL    16
#define BRIDGE_DIRECT_IDLE_MS 30000

struct bridge_direct_conn {
	char host[256];
	int port;
	SSL *ssl;           /* NULL: a free slot */
	int fd;
	uint64_t ms;        /* when it went idle */
};
struct bridge_direct_sess {
	char host[256];
	int port;
	SSL_SESSION *s;
};
static struct bridge_direct_conn bridge_direct_pool[BRIDGE_DIRECT_POOL];
static struct bridge_direct_sess bridge_direct_sessions[BRIDGE_DIRECT_POOL];
static unsigned bridge_direct_sess_cursor;
static pthread_mutex_t bridge_direct_lock = PTHREAD_MUTEX_INITIALIZER;

static void bridge_direct_close(SSL *ssl, int fd, int clean)
{
	if (ssl) {
		if (clean)
			SSL_shutdown(ssl);
		SSL_free(ssl);
	}
	if (fd >= 0)
		close(fd);
}

/* An idle connection to host:port the server has not closed, or 0 */
static int bridge_direct_take(const char *host, int port, SSL **ssl, int *fd)
{
	uint64_t now = bridge_now_ms();

	for (;;) {
		struct bridge_direct_conn c = { .ssl = NULL };
		pthread_mutex_lock(&bridge_direct_lock);
		for (int i = 0; i < BRIDGE_DIRECT_POOL; i++) {
			struct bridge_direct_conn *p = &bridge_direct_pool[i];
			if (p->ssl && p->port == port && !strcmp(p->host, host)) {
				c = *p;
				p->ssl = NULL;
				break;
			}
		}
		pthread_mutex_unlock(&bridge_direct_lock);
		if (!c.ssl)
			return 0;
		/* readable while idle: the server's close_notify or FIN */
		struct pollfd pf = { c.fd, POLLIN, 0 };
		if (now - c.ms < BRIDGE_DIRECT_IDLE_MS && poll(&pf, 1, 0) == 0 &&
		    SSL_pending(c.ssl) == 0) {
			*ssl = c.ssl;
			*fd = c.fd;
			return 1;
		}
		bridge_direct_close(c.ssl, c.fd, 0);
	}
}

static void bridge_direct_give(const char *host, int port, SSL *ssl, int fd)
{
	struct bridge_direct_conn old = { .ssl = NULL };
	int slot = 0;
	uint64_t now = bridge_now_ms();

	pthread_mutex_lock(&bridge_direct_lock);
	for (int i = 0; i < BRIDGE_DIRECT_POOL; i++) {
		if (!bridge_direct_pool[i].ssl) {
			slot = i;
			break;
		}
		if (bridge_direct_pool[i].ms < bridge_direct_pool[slot].ms)
			slot = i;   /* full: the one idle the longest makes room */
	}
	old = bridge_direct_pool[slot];
	struct bridge_direct_conn *p = &bridge_direct_pool[slot];
	snprintf(p->host, sizeof(p->host), "%s", host);
	p->port = port;
	p->ssl = ssl;
	p->fd = fd;
	p->ms = now;
	pthread_mutex_unlock(&bridge_direct_lock);
	if (old.ssl)
		bridge_direct_close(old.ssl, old.fd, 1);
}

static SSL_SESSION *bridge_direct_session_get(const char *host, int port)
{
	SSL_SESSION *s = NULL;

	pthread_mutex_lock(&bridge_direct_lock);
	for (int i = 0; i < BRIDGE_DIRECT_POOL; i++) {
		struct bridge_direct_sess *e = &bridge_direct_sessions[i];
		if (e->s && e->port == port && !strcmp(e->host, host)) {
			s = e->s;
			SSL_SESSION_up_ref(s);
			break;
		}
	}
	pthread_mutex_unlock(&bridge_direct_lock);
	return s;
}

static void bridge_direct_session_put(const char *host, int port, SSL *ssl)
{
	SSL_SESSION *s = SSL_get1_session(ssl), *old = NULL;

	if (!s)
		return;
	if (!SSL_SESSION_is_resumable(s)) {
		SSL_SESSION_free(s);
		return;
	}
	pthread_mutex_lock(&bridge_direct_lock);
	struct bridge_direct_sess *e = NULL;
	for (int i = 0; i < BRIDGE_DIRECT_POOL && !e; i++)
		if (bridge_direct_sessions[i].s && bridge_direct_sessions[i].port == port &&
		    !strcmp(bridge_direct_sessions[i].host, host))
			e = &bridge_direct_sessions[i];
	if (!e)
		e = &bridge_direct_sessions[bridge_direct_sess_cursor++ % BRIDGE_DIRECT_POOL];
	old = e->s;
	snprintf(e->host, sizeof(e->host), "%s", host);
	e->port = port;
	e->s = s;
	pthread_mutex_unlock(&bridge_direct_lock);
	if (old)
		SSL_SESSION_free(old);
}

static void bridge_direct_pool_free(void)
{
	pthread_mutex_lock(&bridge_direct_lock);
	for (int i = 0; i < BRIDGE_DIRECT_POOL; i++) {
		struct bridge_direct_conn *p = &bridge_direct_pool[i];
		if (p->ssl)
			bridge_direct_close(p->ssl, p->fd, 0);
		p->ssl = NULL;
		if (bridge_direct_sessions[i].s)
			SSL_SESSION_free(bridge_direct_sessions[i].s);
		bridge_direct_sessions[i].s = NULL;
	}
	pthread_mutex_unlock(&bridge_direct_lock);
}

/* A new TLS connection to host:port. Returns 0, or -1 with why set. */
static int bridge_direct_open(const char *host, int port, SSL **out, int *ofd,
			      char *why, size_t wcap)
{
	struct sockaddr_storage addr;
	socklen_t alen = 0;

	if (bridge_dest_find(host, port, &addr, &alen) != 0 &&
	    bridge_resolve(host, port, &addr, &alen) != 0) {
		snprintf(why, wcap, "ePtracer: %s was never reached by the app and does not resolve",
			 host);
		return -1;
	}
	int fd = bridge_dial(&addr, alen);
	if (fd < 0) {
		snprintf(why, wcap, "ePtracer: %s:%d cannot be reached", host, port);
		return -1;
	}
	SSL *ssl = bridge_direct_ctx ? SSL_new(bridge_direct_ctx) : NULL;
	if (!ssl) {
		snprintf(why, wcap, "ePtracer: the connection to %s:%d failed", host, port);
		close(fd);
		return -1;
	}
	struct in6_addr ip;
	if (inet_pton(AF_INET, host, &ip) != 1 && inet_pton(AF_INET6, host, &ip) != 1)
		SSL_set_tlsext_host_name(ssl, host);
	SSL_SESSION *sess = bridge_direct_session_get(host, port);
	if (sess) {
		SSL_set_session(ssl, sess);
		SSL_SESSION_free(sess);
	}
	SSL_set_fd(ssl, fd);
	if (SSL_connect(ssl) != 1) {
		snprintf(why, wcap, "ePtracer: TLS handshake with %s:%d failed", host, port);
		bridge_direct_close(ssl, fd, 0);
		return -1;
	}
	*out = ssl;
	*ofd = fd;
	return 0;
}

/*
 * Send req, read its answer into out. *wrote: the request left whole;
 * *got: bytes of answer received. Returns 0 with the answer complete.
 */
static int bridge_direct_exchange(SSL *ssl, int fd, const char *req, size_t len, int is_head,
				  struct dbuf *out, int *until_close, int *wrote, size_t *got)
{
	*wrote = 0;
	*got = 0;
	if (bridge_ssl_write_all(ssl, fd, req, len) != 0)
		return -1;
	*wrote = 1;

	size_t off = 0;   /* start of the response being framed (after interim ones) */
	char buf[65536];
	for (;;) {
		struct h1_info ai;
		enum h1_result r = out->len > off ?
			h1_frame(out->p + off, out->len - off, H1_RESPONSE, is_head, &ai) : H1_INCOMPLETE;
		if (r == H1_INVALID)
			return -1;
		if (r == H1_COMPLETE) {
			off += ai.total;
			if (ai.status / 100 == 1 && ai.status != 101)
				continue;   /* interim: the final answer follows */
			out->len = off;
			return 0;
		}
		int n = SSL_read(ssl, buf, sizeof(buf));
		if (n <= 0) {
			if (r == H1_UNTIL_CLOSE) {
				*until_close = 1;
				return 0;
			}
			return -1;
		}
		*got += (size_t)n;
		if (dbuf_put(out, buf, (size_t)n) != 0)
			return -1;
	}
}

/* Methods a client may send again when a kept-alive connection turns out
 * closed before any answer (RFC 9110 9.2.2) */
static int bridge_idempotent(const char *req, size_t len)
{
	static const char *const m[] = { "GET ", "HEAD ", "OPTIONS ", "PUT ", "DELETE ",
					  "TRACE " };
	for (size_t i = 0; i < sizeof(m) / sizeof(m[0]); i++) {
		size_t l = strlen(m[i]);
		if (len >= l && !memcmp(req, m[i], l))
			return 1;
	}
	return 0;
}

static int bridge_direct(const char *host, int port, const char *req, size_t len,
			 int is_head, struct dbuf *out, int *until_close, char *why, size_t wcap)
{
	SSL *ssl = NULL;
	int fd = -1;
	int reused = bridge_direct_take(host, port, &ssl, &fd);

	*until_close = 0;
	for (;;) {
		if (!reused && bridge_direct_open(host, port, &ssl, &fd, why, wcap) != 0)
			return -1;
		int wrote = 0;
		size_t got = 0;
		out->len = 0;
		if (bridge_direct_exchange(ssl, fd, req, len, is_head, out, until_close,
					   &wrote, &got) == 0)
			break;
		bridge_direct_close(ssl, fd, 0);
		ssl = NULL;
		fd = -1;
		/* a kept-alive connection the server closed meanwhile: the request
		 * never reached it if it could not be written; if it was, only an
		 * idempotent one goes again — never a POST twice */
		if (reused && got == 0 && (!wrote || bridge_idempotent(req, len))) {
			reused = 0;
			continue;
		}
		if (reused && got == 0)
			snprintf(why, wcap, "ePtracer: %s:%d closed the kept-alive connection "
				 "without answering; not sent again", host, port);
		else
			snprintf(why, wcap, "ePtracer: the connection to %s:%d failed", host, port);
		return -1;
	}

	bridge_direct_session_put(host, port, ssl);
	struct h1_info qi, ai;
	int keep = !*until_close &&
		   h1_frame(out->p, out->len, H1_RESPONSE, is_head, &ai) == H1_COMPLETE &&
		   ai.status != 101 && !bridge_head_close(out->p, ai.head_len) &&
		   h1_frame(req, len, H1_REQUEST, 0, &qi) == H1_COMPLETE &&
		   !bridge_head_close(req, qi.head_len) && !strncmp(out->p, "HTTP/1.1", 8);
	if (keep)
		bridge_direct_give(host, port, ssl, fd);
	else
		bridge_direct_close(ssl, fd, 1);
	return 0;
}

static void *bridge_upstream_conn(void *arg)
{
	int fd = (int)(intptr_t)arg;
	SSL *ssl = NULL;
	char head[4096];
	size_t used = 0;

	/* CONNECT host:port from the proxy, answered before any TLS */
	while (used < sizeof(head) - 1) {
		ssize_t n = read(fd, head + used, sizeof(head) - 1 - used);
		if (n <= 0)
			goto out;
		used += (size_t)n;
		head[used] = '\0';
		if (strstr(head, "\r\n\r\n"))
			break;
	}
	if (strncmp(head, "CONNECT ", 8) != 0) {
		static const char nope[] = "HTTP/1.1 405 Method Not Allowed\r\n"
			"Content-Length: 0\r\nConnection: close\r\n\r\n";
		bridge_write_all(fd, nope, sizeof(nope) - 1);
		goto out;
	}
	static const char ok[] = "HTTP/1.1 200 Connection established\r\n\r\n";
	if (bridge_write_all(fd, ok, sizeof(ok) - 1) != 0)
		goto out;

	/* CONNECT host:port — the destination the proxy forwards to */
	char chost[256] = "";
	int cport = 0;
	{
		char *t = head + 8, *sp = strchr(t, ' '), *colon;
		if (sp)
			*sp = '\0';
		colon = strrchr(t, ':');
		if (colon && !strchr(colon, ']')) {
			cport = atoi(colon + 1);
			*colon = '\0';
		}
		if (*t == '[') {
			t++;
			char *rb = strchr(t, ']');
			if (rb)
				*rb = '\0';
		}
		snprintf(chost, sizeof(chost), "%.255s", t);
		if (cport <= 0 || cport > 65535)
			cport = 443;
	}

	ssl = SSL_new(bridge_upstream_ctx);
	if (!ssl)
		goto out;
	SSL_set_fd(ssl, fd);
	if (SSL_accept(ssl) != 1)
		goto out;

	struct dbuf req = { 0 };
	for (;;) {
		struct h1_info info;
		int r = bridge_read_request(ssl, &req, &info);
		if (r <= 0)
			break;

		size_t len = info.total;
		uint64_t id = 0, n = 0;
		enum bridge_match_kind mk = MATCH_NONE;
		struct bridge_flow *f = NULL;
		int waited = 0;

	rematch:
		/* which app request is it? The match is re-checked under the
		 * flow lock: another UPSTREAM connection may have taken it */
		for (int attempt = 0; attempt < 4 && !f; attempt++) {
			mk = bridge_match(chost, cport, req.p, len, &id, &n);
			if (mk != MATCH_PENDING)
				break;
			f = flow_get(id);
			if (!f)
				continue;
			pthread_mutex_lock(&f->lock);
			struct bridge_msg *cm = bridge_msg(f, n);
			if (cm && cm->state == MSG_PENDING && f->alive)
				break;   /* f->lock held from here */
			pthread_mutex_unlock(&f->lock);
			flow_put(f);
			f = NULL;
			mk = MATCH_NONE;
		}

		if (!f) {
			char rpath[512];
			bridge_request_path(req.p, len, rpath, sizeof(rpath));
			if (mk == MATCH_DUPLICATE) {
				bridge_count(&bridge_stats.rejected_duplicate);
				bridge_log("[bridge] %s %s%s refused: already delivered (duplicate)",
					   info.method, chost, rpath);
				bridge_reply(ssl, 409, BRIDGE_DUP_TEXT);
				dbuf_drop(&req, len);
				continue;
			}
			/* abandoned a moment ago: the app may be about to ask for it
			 * again, and then this copy serves it (bridge_new_msg() takes
			 * the tomb as it does). One more match once the tomb is gone. */
			if (bridge_tomb_fresh(chost, cport, req.p, len)) {
				if (!waited)
					bridge_log("[bridge] %s %s%s: abandoned by the app a moment "
						   "ago, waiting in case it asks again", info.method,
						   chost, rpath);
				waited = 1;
				usleep(50 * 1000);
				goto rematch;
			}
			if (waited == 1) {
				waited = 2;
				goto rematch;
			}
			if (bridge_tomb_take(chost, cport, req.p, len)) {
				bridge_count(&bridge_stats.rejected_late);
				bridge_log("[bridge] %s %s%s refused: the app abandoned it",
					   info.method, chost, rpath);
				bridge_reply(ssl, 410, "ePtracer: the app abandoned this request, "
						      "not delivered");
				dbuf_drop(&req, len);
				continue;
			}
			/* the proxy's own request: Repeater, Intruder, an edited target */
			struct dbuf answer = { 0 };
			int until_close = 0;
			char why[160] = "";
			int st = bridge_direct(chost, cport, req.p, len, info.is_head, &answer,
					       &until_close, why, sizeof(why));
			bridge_count(&bridge_stats.direct);
			if (st == 0) {
				struct h1_info ai;
				h1_frame(answer.p, answer.len, H1_RESPONSE, info.is_head, &ai);
				bridge_log("[bridge] %s %s:%d%s: not an app request, sent on a "
					   "connection of its own: %d", info.method, chost, cport,
					   rpath, ai.status);
				bridge_ssl_write_all(ssl, fd, answer.p, answer.len);
			} else {
				bridge_log("[bridge] %s %s:%d%s: not an app request, the server "
					   "could not be reached (%s)", info.method, chost, cport,
					   rpath, why);
				bridge_reply(ssl, 502, why);
			}
			dbuf_free(&answer);
			dbuf_drop(&req, len);
			if (st == 0 && until_close)
				break;   /* the end of the answer is the end of the connection */
			continue;
		}

		struct dbuf answer = { 0 };
		int status = 0, ws = 0;
		char srv_why[200] = "";
		struct bridge_msg *m = bridge_msg(f, n);
		int is_head = m ? m->is_head : 0;
		status = bridge_deliver(f, n, req.p, len);
		if (status == 0) {
			int t = bridge_take_response(f, m, is_head, &answer);
			if (t == 1 && m) {
				/* still coming: passed on as it comes, until it ends */
				int pr = bridge_pump(ssl, fd, f, m);
				pthread_mutex_unlock(&f->lock);
				flow_put(f);
				dbuf_free(&answer);
				dbuf_drop(&req, len);
				if (pr != 0)
					break;
				continue;
			}
			if (t == -2) {
				status = 504;
				if (!f->h2) {
					/* HTTP/1.1: an answer arriving later would be
					 * attributed to the next request */
					f->fail = 1;
					shutdown(f->client_fd, SHUT_RDWR);
				}
			} else if (t != 0) {
				status = 502;
				if (m && m->srv_why)
					snprintf(srv_why, sizeof(srv_why), "%s", m->srv_why);
				if (m && !m->srv_why)
					bridge_log("[bridge] %llu.%llu: delivered, no answer: the "
						   "app's connection to the server is gone",
						   (unsigned long long)f->id, (unsigned long long)n);
			}
			if (status == 0 && m && !m->answered) {
				if (m->lost)
					bridge_answer_from_upstream(f, m, answer.p, answer.len);
				else
					dbuf_put(&m->answer, answer.p, answer.len);
			}
			struct h1_info ai;
			if (status == 0 && !f->h2 &&
			    h1_frame(answer.p, answer.len, H1_RESPONSE, 0, &ai) == H1_COMPLETE &&
			    ai.status == 101) {
				/* WebSocket: this connection becomes the proxy's end of
				 * the server side; whatever the server already sent behind
				 * the 101 (a gateway's HELLO) is still in f->resp */
				f->ws = 1;
				f->ws_evfd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
				ws = f->ws_evfd >= 0;
				if (!ws)
					f->fail = 1;
				bridge_log("[bridge] %llu: switched protocols (WebSocket?), now "
					   "a byte stream through the proxy", (unsigned long long)f->id);
			}
		}
		pthread_mutex_unlock(&f->lock);
		if (!ws)
			flow_put(f);

		if (status == 0)
			SSL_write(ssl, answer.p, (int)answer.len);
		else if (status == 503)
			bridge_reply(ssl, 503, "ePtracer: the server was closing the app's connection "
					       "(GOAWAY): not sent, the app retries it on a new one");
		else if (status == 502 && srv_why[0])
			bridge_reply(ssl, 502, srv_why);
		else
			bridge_reply(ssl, status,
				     status == 409 ? BRIDGE_DUP_TEXT :
				     status == 410 ? "ePtracer: dropped or abandoned, not delivered" :
				     status == 504 ? "ePtracer: delivered, the server did not answer in time" :
				     status == 400 ? "ePtracer: unknown request" :
				     "ePtracer: the server connection failed");
		dbuf_free(&answer);
		dbuf_drop(&req, len);
		if (ws) {
			bridge_ws_relay(ssl, fd, f);
			flow_put(f);
			break;   /* this connection was the stream */
		}
	}
	dbuf_free(&req);
out:
	if (ssl) {
		SSL_shutdown(ssl);
		SSL_free(ssl);
	}
	close(fd);
	return NULL;
}

static void *bridge_accept_loop(void *unused)
{
	(void)unused;
	while (bridge_running) {
		struct pollfd p = { bridge_listen_fd, POLLIN, 0 };
		if (poll(&p, 1, 300) <= 0)
			continue;
		struct sockaddr_in peer;
		socklen_t pl = sizeof(peer);
		int fd = accept(bridge_listen_fd, (struct sockaddr *)&peer, &pl);
		if (fd < 0)
			continue;
		/* only the proxy, on this machine */
		if (peer.sin_family != AF_INET ||
		    (ntohl(peer.sin_addr.s_addr) >> 24) != 127) {
			close(fd);
			continue;
		}
		bridge_nodelay(fd);
		pthread_t t;
		if (pthread_create(&t, NULL, bridge_upstream_conn, (void *)(intptr_t)fd) != 0) {
			close(fd);
			continue;
		}
		pthread_detach(t);
	}
	return NULL;
}

int splice_bridge_start(const struct splice_bridge_cfg *cfg)
{
	bridge_cfg = *cfg;
	if (bridge_cfg.hold_ms <= 0)
		bridge_cfg.hold_ms = 200;

	bridge_upstream_ctx = proxy_upstream_ctx(cfg->cert_file, cfg->key_file);
	if (!bridge_upstream_ctx)
		return -1;
	/* requests of the proxy's own: a client that, like Burp, does not verify
	 * the server, and speaks HTTP/1.1 as the proxy does */
	bridge_direct_ctx = SSL_CTX_new(TLS_client_method());
	if (bridge_direct_ctx) {
		static const unsigned char alpn[] = "\x08http/1.1";
		SSL_CTX_set_verify(bridge_direct_ctx, SSL_VERIFY_NONE, NULL);
		SSL_CTX_set_session_cache_mode(bridge_direct_ctx, SSL_SESS_CACHE_CLIENT);
		SSL_CTX_set_alpn_protos(bridge_direct_ctx, alpn, sizeof(alpn) - 1);
	}

	bridge_listen_fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	int one = 1;
	setsockopt(bridge_listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	struct sockaddr_in a = { .sin_family = AF_INET,
				 .sin_port = htons((uint16_t)cfg->upstream_port) };
	inet_pton(AF_INET, cfg->upstream_host[0] ? cfg->upstream_host : "127.0.0.1", &a.sin_addr);
	if (bridge_listen_fd < 0 || bind(bridge_listen_fd, (struct sockaddr *)&a, sizeof(a)) != 0 ||
	    listen(bridge_listen_fd, 64) != 0) {
		if (bridge_listen_fd >= 0)
			close(bridge_listen_fd);
		bridge_listen_fd = -1;
		SSL_CTX_free(bridge_upstream_ctx);
		bridge_upstream_ctx = NULL;
		return -1;
	}
	socklen_t al = sizeof(a);
	getsockname(bridge_listen_fd, (struct sockaddr *)&a, &al);
	bridge_port = ntohs(a.sin_port);

	bridge_running = 1;
	if (pthread_create(&bridge_accept_thread, NULL, bridge_accept_loop, NULL) != 0) {
		bridge_running = 0;
		close(bridge_listen_fd);
		bridge_listen_fd = -1;
		SSL_CTX_free(bridge_upstream_ctx);
		bridge_upstream_ctx = NULL;
		return -1;
	}
	return 0;
}

int splice_bridge_upstream_port(void) { return bridge_port; }

void splice_bridge_get_stats(struct splice_bridge_stats *out)
{
	pthread_mutex_lock(&bridge_lock);
	*out = bridge_stats;
	pthread_mutex_unlock(&bridge_lock);
}

void splice_bridge_stop(void)
{
	if (bridge_running) {
		bridge_running = 0;
		pthread_join(bridge_accept_thread, NULL);
	}
	if (bridge_listen_fd >= 0) {
		close(bridge_listen_fd);
		bridge_listen_fd = -1;
	}
	if (bridge_upstream_ctx) {
		SSL_CTX_free(bridge_upstream_ctx);
		bridge_upstream_ctx = NULL;
	}
	bridge_direct_pool_free();
	if (bridge_direct_ctx) {
		SSL_CTX_free(bridge_direct_ctx);
		bridge_direct_ctx = NULL;
	}
}

#include "splice_bridge_h2.c"
