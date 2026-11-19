/*
 * HTTP/2 through the proxy sandwich — #included by tracers/splice_bridge.c.
 *
 * An app that negotiated h2 with the real server multiplexes its requests and
 * compresses their headers with HPACK, whose state spans the whole connection:
 * its frames cannot be edited and passed on. So HTTP/2 is terminated on both
 * legs of the app's own TLS session:
 *
 *   app ──h2──▶ [app session: we are its server] ──HTTP/1.1──▶ proxy
 *   proxy ──▶ UPSTREAM ──▶ [srv session: we are the client] ──h2──▶ server
 *
 * Each app stream becomes one HTTP/1.1 request for the proxy and goes through
 * exactly the same at-most-once path as an HTTP/1.1 request
 * (bridge_new_msg() / bridge_deliver()); only the last step differs, the
 * request being submitted as a new stream of the server session. Answers come
 * back by stream id, so a late one can never be attributed to another request.
 *
 * Framing, HPACK and flow control are nghttp2's. What the conversion does:
 *  - pseudo headers <-> start line and Host;
 *  - cookie fields joined with "; " for HTTP/1.1 (RFC 9113 §8.2.3);
 *  - connection-specific fields dropped (forbidden in h2);
 *  - Content-Length restated from the body that is actually sent;
 *  - response trailers (gRPC's grpc-status) carried as chunked trailers.
 * Not handled: request trailers, server push (disabled), extended CONNECT.
 *
 * All entry points are called with f->lock held.
 */

#include <nghttp2/nghttp2.h>

/* Large local windows: the bridge buffers whole messages (all but streamed
 * answers) anyway, and fewer WINDOW_UPDATE round trips means less latency */
#define H2_LOCAL_WINDOW (16 * 1024 * 1024)
#define H2_MAX_FIELDS   256

static const char h2_preface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/* One stream, on either session: what is received is assembled as HTTP/1.1,
 * what is sent (a body, then maybe trailers) is served by h2_read_body(). */
struct h2_stream {
	int32_t  id;
	uint64_t msg;               /* srv session: the bridge request it answers */
	int      is_head;
	char     method[16];
	struct dbuf path, authority;
	struct dbuf head;           /* "name: value\r\n" lines */
	struct dbuf cookie;
	struct dbuf trailers;
	struct dbuf body;
	int      status;
	int      interim;           /* last header block was a 1xx */
	int      in_trailers;
	int      complete;

	/* outgoing */
	char    *out;
	size_t   out_len, out_off;
	char    *trailer_store;
	nghttp2_nv *out_trailers;
	size_t   n_out_trailers;
	/* outgoing as it comes (h2_read_stream()): what is not sent yet, and
	 * whether the end is known */
	struct dbuf sout;
	int      seof;

	/* A request whose body is still coming BRIDGE_STREAM_AFTER_MS after its
	 * head (a client or bidirectional gRPC stream) cannot be one HTTP/1.1
	 * request for the proxy: it goes to the server directly, on a stream of
	 * its own, both ways as it comes (h2_go_direct()). */
	uint64_t begun_ms;          /* app session: when its head, or body bytes, last came */
	int      headed;            /* srv session, direct: the app has the answer's head */
	int      direct;            /* either session: a stream relayed directly */
	int32_t  peer;              /* ... and the id of its other half */
	struct h2_stream *next_open;
};

struct bridge_h2 {
	struct bridge_flow *f;
	nghttp2_session *app;
	nghttp2_session *srv;
	struct h2_stream *open;     /* app requests whose body has not ended */
	int goaway;                 /* the server sent GOAWAY: no new stream */
};

static void h2_open_remove(struct bridge_h2 *h, struct h2_stream *st)
{
	for (struct h2_stream **pp = &h->open; *pp; pp = &(*pp)->next_open)
		if (*pp == st) {
			*pp = st->next_open;
			st->next_open = NULL;
			return;
		}
}

static void h2_stream_free(struct h2_stream *st)
{
	if (!st)
		return;
	dbuf_free(&st->path);
	dbuf_free(&st->authority);
	dbuf_free(&st->head);
	dbuf_free(&st->cookie);
	dbuf_free(&st->trailers);
	dbuf_free(&st->body);
	dbuf_free(&st->sout);
	free(st->out);
	free(st->trailer_store);
	free(st->out_trailers);
	free(st);
}

static int h2_is(const uint8_t *s, size_t n, const char *lit)
{
	return strlen(lit) == n && memcmp(s, lit, n) == 0;
}

/* Fields that only mean something to an HTTP/1.1 connection */
static int h2_hop_by_hop(const char *n, size_t l)
{
	static const char *const hop[] = { "connection", "keep-alive", "proxy-connection",
					   "transfer-encoding", "upgrade" };
	for (size_t i = 0; i < sizeof(hop) / sizeof(*hop); i++)
		if (strlen(hop[i]) == l && strncasecmp(hop[i], n, l) == 0)
			return 1;
	return 0;
}

static int h2_put_line(struct dbuf *d, const void *n, size_t nl, const void *v, size_t vl)
{
	return dbuf_put(d, n, nl) || dbuf_put(d, ": ", 2) || dbuf_put(d, v, vl) ||
	       dbuf_put(d, "\r\n", 2);
}

static int h2_flush(struct bridge_flow *f, nghttp2_session *sess, enum splice_dir dir)
{
	for (;;) {
		const uint8_t *data;
		ssize_t n = nghttp2_session_mem_send(sess, &data);
		if (n < 0)
			return -1;
		if (n == 0)
			return 0;
		if (tls_splice_send(f->s, dir, TLS_CT_APPLICATION_DATA, data, (size_t)n) != 0)
			return -1;
	}
}

static ssize_t h2_read_body(nghttp2_session *session, int32_t stream_id, uint8_t *buf,
			    size_t length, uint32_t *data_flags, nghttp2_data_source *source,
			    void *user)
{
	(void)user;
	struct h2_stream *st = source->ptr;
	size_t n = st->out_len - st->out_off;
	if (n > length)
		n = length;
	memcpy(buf, st->out + st->out_off, n);
	st->out_off += n;
	if (st->out_off == st->out_len) {
		*data_flags |= NGHTTP2_DATA_FLAG_EOF;
		if (st->n_out_trailers) {
			*data_flags |= NGHTTP2_DATA_FLAG_NO_END_STREAM;
			nghttp2_submit_trailer(session, stream_id, st->out_trailers,
					       st->n_out_trailers);
		}
	}
	return (ssize_t)n;
}

/* A body sent as it comes: what is there now; deferred while more may come */
static ssize_t h2_read_stream(nghttp2_session *session, int32_t stream_id, uint8_t *buf,
			      size_t length, uint32_t *data_flags, nghttp2_data_source *source,
			      void *user)
{
	(void)user;
	struct h2_stream *st = source->ptr;
	size_t n = st->sout.len < length ? st->sout.len : length;
	if (!n && !st->seof)
		return NGHTTP2_ERR_DEFERRED;
	memcpy(buf, st->sout.p, n);
	dbuf_drop(&st->sout, n);
	if (st->seof && !st->sout.len) {
		*data_flags |= NGHTTP2_DATA_FLAG_EOF;
		if (st->n_out_trailers) {
			*data_flags |= NGHTTP2_DATA_FLAG_NO_END_STREAM;
			nghttp2_submit_trailer(session, stream_id, st->out_trailers,
					       st->n_out_trailers);
		}
	}
	return (ssize_t)n;
}

/* ---- parsing an HTTP/1.1 message from the proxy ------------------------ */

struct h1_field {
	char  *name;     /* lowercased in place */
	size_t nl;
	char  *value;
	size_t vl;
};

struct h1_parsed {
	char  *start;    /* start line, NUL terminated in place */
	struct h1_field f[H2_MAX_FIELDS];
	size_t nf;
	struct h1_field t[H2_MAX_FIELDS];   /* trailers */
	size_t nt;
	struct dbuf body;
};

/* Split "name: value\r\n" lines in [p, end) into fields. Lowercases the names. */
static int h2_fields(char *p, char *end, struct h1_field *out, size_t *n)
{
	*n = 0;
	while (p < end) {
		char *le = memmem(p, (size_t)(end - p), "\r\n", 2);
		if (!le)
			le = end;
		if (le == p)
			break;
		char *colon = memchr(p, ':', (size_t)(le - p));
		if (colon) {
			if (*n == H2_MAX_FIELDS)
				return -1;
			char *v = colon + 1, *ve = le;
			while (v < ve && (*v == ' ' || *v == '\t'))
				v++;
			while (ve > v && (ve[-1] == ' ' || ve[-1] == '\t'))
				ve--;
			for (char *c = p; c < colon; c++)
				*c = (char)tolower((unsigned char)*c);
			out[*n] = (struct h1_field){ p, (size_t)(colon - p), v, (size_t)(ve - v) };
			(*n)++;
		}
		p = le + 2;
	}
	return 0;
}

/* Parse a complete message (a mutable copy: names are lowercased in place). */
static int h2_parse_h1(char *msg, size_t len, enum h1_kind kind, int is_head,
		       struct h1_parsed *out)
{
	struct h1_info info;
	memset(out, 0, sizeof(*out));
	enum h1_result r = h1_frame(msg, len, kind, is_head, &info);
	if (r != H1_COMPLETE && r != H1_UNTIL_CLOSE)
		return -1;
	size_t total = r == H1_COMPLETE ? info.total : len;

	char *eol = memmem(msg, info.head_len, "\r\n", 2);
	*eol = '\0';
	out->start = msg;
	if (h2_fields(eol + 2, msg + info.head_len - 2, out->f, &out->nf) != 0)
		return -1;

	char *p = msg + info.head_len, *end = msg + total;
	/* the same decision h1_frame framed the message with: a second,
	 * looser test could de-chunk a body whose framing was never checked */
	if (!info.chunked || r != H1_COMPLETE)
		return dbuf_put(&out->body, p, (size_t)(end - p));

	/* de-chunk; h1_frame already proved the framing, the checks below
	 * only keep a mistake there from turning into a wild copy */
	for (;;) {
		char *le = memmem(p, (size_t)(end - p), "\r\n", 2);
		if (!le)
			return -1;
		unsigned long size = strtoul(p, NULL, 16);
		p = le + 2;
		if (size == 0)
			return h2_fields(p, end, out->t, &out->nt);
		if (size > (size_t)(end - p) || (size_t)(end - p) - size < 2)
			return -1;
		if (dbuf_put(&out->body, p, size) != 0)
			return -1;
		p += size + 2;
	}
}

static int h2_status_ok(const char *start, int *status)
{
	/* "HTTP/1.1 200 ..." */
	if (strncmp(start, "HTTP/1.", 7) != 0 || strlen(start) < 12)
		return -1;
	*status = atoi(start + 9);
	return *status >= 100 && *status <= 999 ? 0 : -1;
}

static const char *h2_reason(int status)
{
	switch (status) {
	case 200: return "OK";
	case 201: return "Created";
	case 204: return "No Content";
	case 206: return "Partial Content";
	case 301: return "Moved Permanently";
	case 302: return "Found";
	case 304: return "Not Modified";
	case 400: return "Bad Request";
	case 401: return "Unauthorized";
	case 403: return "Forbidden";
	case 404: return "Not Found";
	case 500: return "Internal Server Error";
	case 502: return "Bad Gateway";
	case 503: return "Service Unavailable";
	default:  return "";
	}
}

#define H2_NV(n, nl, v, vl) ((nghttp2_nv){ (uint8_t *)(n), (uint8_t *)(v), (nl), (vl), \
					   NGHTTP2_NV_FLAG_NONE })

/* Copy trailers into storage owned by the stream: they are submitted later,
 * from the data callback, after the body. */
static int h2_keep_trailers(struct h2_stream *st, const struct h1_field *t, size_t nt)
{
	size_t bytes = 0;
	for (size_t i = 0; i < nt; i++)
		bytes += t[i].nl + t[i].vl;
	st->trailer_store = malloc(bytes ? bytes : 1);
	st->out_trailers = calloc(nt ? nt : 1, sizeof(nghttp2_nv));
	if (!st->trailer_store || !st->out_trailers)
		return -1;
	char *p = st->trailer_store;
	for (size_t i = 0; i < nt; i++) {
		memcpy(p, t[i].name, t[i].nl);
		memcpy(p + t[i].nl, t[i].value, t[i].vl);
		st->out_trailers[i] = H2_NV(p, t[i].nl, p + t[i].nl, t[i].vl);
		p += t[i].nl + t[i].vl;
	}
	st->n_out_trailers = nt;
	return 0;
}

/* ---- app session: we are the app's server ------------------------------ */

static int h2_app_begin_headers(nghttp2_session *s, const nghttp2_frame *fr, void *user)
{
	struct bridge_h2 *h = user;
	if (fr->hd.type != NGHTTP2_HEADERS)
		return 0;
	struct h2_stream *st = nghttp2_session_get_stream_user_data(s, fr->hd.stream_id);
	if (fr->headers.cat == NGHTTP2_HCAT_REQUEST) {
		st = calloc(1, sizeof(*st));
		if (!st)
			return NGHTTP2_ERR_CALLBACK_FAILURE;
		st->id = fr->hd.stream_id;
		st->begun_ms = bridge_now_ms();
		st->next_open = h->open;
		h->open = st;
		nghttp2_session_set_stream_user_data(s, fr->hd.stream_id, st);
	} else if (st) {
		st->in_trailers = 1;   /* request trailers: not carried (see top) */
	}
	return 0;
}

static int h2_app_header(nghttp2_session *s, const nghttp2_frame *fr, const uint8_t *name,
			 size_t nl, const uint8_t *value, size_t vl, uint8_t flags, void *user)
{
	(void)flags; (void)user;
	struct h2_stream *st = nghttp2_session_get_stream_user_data(s, fr->hd.stream_id);
	if (!st || st->in_trailers)
		return 0;
	int bad = 0;
	if (h2_is(name, nl, ":method")) {
		size_t n = vl < sizeof(st->method) - 1 ? vl : sizeof(st->method) - 1;
		memcpy(st->method, value, n);
		st->method[n] = '\0';
	} else if (h2_is(name, nl, ":path")) {
		bad = dbuf_put(&st->path, value, vl);
	} else if (h2_is(name, nl, ":authority")) {
		bad = dbuf_put(&st->authority, value, vl);
	} else if (nl && name[0] == ':') {
		/* :scheme, :protocol: implied by the connection */
	} else if (h2_is(name, nl, "cookie")) {
		bad = (st->cookie.len && dbuf_put(&st->cookie, "; ", 2)) ||
		      dbuf_put(&st->cookie, value, vl);
	} else if (h2_is(name, nl, "content-length") || h2_is(name, nl, "host")) {
		/* restated from what is actually sent */
	} else {
		bad = h2_put_line(&st->head, name, nl, value, vl);
	}
	return bad ? NGHTTP2_ERR_CALLBACK_FAILURE : 0;
}

static int h2_app_data_chunk(nghttp2_session *s, uint8_t flags, int32_t id,
			     const uint8_t *data, size_t len, void *user)
{
	(void)flags;
	struct bridge_h2 *h = user;
	struct h2_stream *st = nghttp2_session_get_stream_user_data(s, id);
	if (st && st->direct) {
		/* a stream relayed directly: on to the server as it comes */
		struct h2_stream *peer = st->peer ?
			nghttp2_session_get_stream_user_data(h->srv, st->peer) : NULL;
		if (peer) {
			if (dbuf_put(&peer->sout, data, len) != 0)
				return NGHTTP2_ERR_CALLBACK_FAILURE;
			nghttp2_session_resume_data(h->srv, st->peer);
		}
		return 0;
	}
	if (st)
		st->begun_ms = bridge_now_ms();   /* still sending: an upload, not idle */
	if (st && dbuf_put(&st->body, data, len) != 0)
		return NGHTTP2_ERR_CALLBACK_FAILURE;
	return 0;
}

/* A complete request from the app: render it as HTTP/1.1, queue it */
static int h2_app_request(struct bridge_h2 *h, struct h2_stream *st)
{
	struct bridge_flow *f = h->f;
	struct dbuf r = { 0 };
	int rc = -1;

	if (!st->method[0] || !st->path.len || !strcmp(st->method, "CONNECT"))
		goto refuse;   /* extended CONNECT (WebSocket over h2) is not carried */

	const char *auth = st->authority.p;
	size_t al = st->authority.len;
	if (!al) {
		auth = f->authority;
		al = strlen(f->authority);
	}
	int with_length = st->body.len || !strcmp(st->method, "POST") ||
			  !strcmp(st->method, "PUT") || !strcmp(st->method, "PATCH");
	char cl[48];
	snprintf(cl, sizeof(cl), "content-length: %zu\r\n", st->body.len);

	if (dbuf_put(&r, st->method, strlen(st->method)) || dbuf_put(&r, " ", 1) ||
	    dbuf_put(&r, st->path.p, st->path.len) || dbuf_put(&r, " HTTP/1.1\r\nhost: ", 17) ||
	    dbuf_put(&r, auth, al) || dbuf_put(&r, "\r\n", 2) ||
	    (st->head.len && dbuf_put(&r, st->head.p, st->head.len)) ||
	    (st->cookie.len && h2_put_line(&r, "cookie", 6, st->cookie.p, st->cookie.len)) ||
	    (with_length && dbuf_put(&r, cl, strlen(cl))) || dbuf_put(&r, "\r\n", 2))
		goto refuse;
	size_t head_len = r.len;
	if (st->body.len && dbuf_put(&r, st->body.p, st->body.len))
		goto refuse;

	if (bridge_new_msg(f, r.p, r.len, head_len, !strcmp(st->method, "HEAD"),
			   st->method, st->id) == 0)
		rc = 0;
refuse:
	dbuf_free(&r);
	if (rc != 0)
		nghttp2_submit_rst_stream(h->app, NGHTTP2_FLAG_NONE, st->id, NGHTTP2_REFUSED_STREAM);
	return 0;
}

static int h2_app_frame_recv(nghttp2_session *s, const nghttp2_frame *fr, void *user)
{
	struct bridge_h2 *h = user;
	if ((fr->hd.type != NGHTTP2_HEADERS && fr->hd.type != NGHTTP2_DATA) ||
	    !(fr->hd.flags & NGHTTP2_FLAG_END_STREAM))
		return 0;
	struct h2_stream *st = nghttp2_session_get_stream_user_data(s, fr->hd.stream_id);
	if (st && st->direct && !st->complete) {
		/* the app ended its side: so does the server stream */
		st->complete = 1;
		struct h2_stream *peer = st->peer ?
			nghttp2_session_get_stream_user_data(h->srv, st->peer) : NULL;
		if (peer) {
			peer->seof = 1;
			nghttp2_session_resume_data(h->srv, st->peer);
		}
		return 0;
	}
	if (st && !st->complete) {
		st->complete = 1;
		h2_open_remove(h, st);
		h2_app_request(h, st);
	}
	return 0;
}

static int h2_app_stream_close(nghttp2_session *s, int32_t id, uint32_t error, void *user)
{
	struct bridge_h2 *h = user;
	struct bridge_flow *f = h->f;

	if (error != NGHTTP2_NO_ERROR) {
		/* RST_STREAM from the app: it no longer wants this one */
		for (size_t i = 0; i < BRIDGE_MSG_RING; i++) {
			struct bridge_msg *m = &f->msgs[i];
			if (m->state == MSG_PENDING && m->app_stream == id) {
				m->state = MSG_ABANDONED;
				if (m->handed && m->req.len)
					bridge_tomb_add(f, m);   /* a late forward is refused */
				bridge_count(&bridge_stats.abandoned);
				bridge_log("[bridge] %llu.%llu abandoned: the app reset its stream",
					   (unsigned long long)f->id, (unsigned long long)m->n);
			} else if (m->state == MSG_DELIVERED && m->app_stream == id && m->sstate &&
				   !m->answered) {
				/* a stream it no longer wants: the server's goes too */
				m->answered = 1;
				if (m->resp_state == 0)
					bridge_h2_cancel_srv(f, m);
				bridge_log("[bridge] %llu.%llu: the app reset its stream while it was "
					   "being answered", (unsigned long long)f->id,
					   (unsigned long long)m->n);
			}
		}
	}
	struct h2_stream *st = nghttp2_session_get_stream_user_data(s, id);
	if (st) {
		h2_open_remove(h, st);
		if (st->direct && st->peer && error != NGHTTP2_NO_ERROR) {
			struct h2_stream *peer = nghttp2_session_get_stream_user_data(h->srv, st->peer);
			if (peer) {
				peer->peer = 0;
				nghttp2_submit_rst_stream(h->srv, NGHTTP2_FLAG_NONE, st->peer,
							  NGHTTP2_CANCEL);
			}
		}
	}
	h2_stream_free(st);
	nghttp2_session_set_stream_user_data(s, id, NULL);
	return 0;
}

/* ---- srv session: we are the server's client --------------------------- */

static int h2_srv_begin_headers(nghttp2_session *s, const nghttp2_frame *fr, void *user)
{
	(void)user;
	if (fr->hd.type != NGHTTP2_HEADERS)
		return 0;
	struct h2_stream *st = nghttp2_session_get_stream_user_data(s, fr->hd.stream_id);
	if (!st)
		return 0;
	if (st->interim) {
		/* the final answer after a 1xx */
		st->interim = 0;
		st->status = 0;
		st->head.len = 0;
	} else if (fr->headers.cat == NGHTTP2_HCAT_HEADERS && st->status) {
		st->in_trailers = 1;
	}
	return 0;
}

static int h2_srv_header(nghttp2_session *s, const nghttp2_frame *fr, const uint8_t *name,
			 size_t nl, const uint8_t *value, size_t vl, uint8_t flags, void *user)
{
	(void)flags; (void)user;
	struct h2_stream *st = nghttp2_session_get_stream_user_data(s, fr->hd.stream_id);
	if (!st)
		return 0;
	if (h2_is(name, nl, ":status")) {
		char tmp[8] = { 0 };
		memcpy(tmp, value, vl < 7 ? vl : 7);
		st->status = atoi(tmp);
		st->interim = st->status / 100 == 1;
		return 0;
	}
	if (nl && name[0] == ':')
		return 0;
	struct dbuf *d = st->in_trailers ? &st->trailers : &st->head;
	/* a HEAD answer keeps the length of the body it does not carry */
	if (!st->in_trailers && h2_is(name, nl, "content-length") && !st->is_head)
		return 0;
	return h2_put_line(d, name, nl, value, vl) ? NGHTTP2_ERR_CALLBACK_FAILURE : 0;
}

/* The request a stream of the srv session answers, if it is still there */
static struct bridge_msg *h2_srv_msg(struct bridge_h2 *h, const struct h2_stream *st)
{
	struct bridge_msg *m = st ? bridge_msg(h->f, st->msg) : NULL;
	return m && m->srv_stream == st->id ? m : NULL;
}

/* Server payload: kept whole, or handed to the pump once the answer streams */
static int h2_srv_data_chunk(nghttp2_session *s, uint8_t flags, int32_t id,
			     const uint8_t *data, size_t len, void *user)
{
	(void)flags;
	struct h2_stream *st = nghttp2_session_get_stream_user_data(s, id);
	if (!st)
		return 0;
	if (st->direct) {
		struct bridge_h2 *h = user;
		struct h2_stream *peer = st->peer ?
			nghttp2_session_get_stream_user_data(h->app, st->peer) : NULL;
		if (peer) {
			if (dbuf_put(&peer->sout, data, len) != 0)
				return NGHTTP2_ERR_CALLBACK_FAILURE;
			nghttp2_session_resume_data(h->app, st->peer);
		}
		return 0;
	}
	struct bridge_msg *m = h2_srv_msg(user, st);
	struct dbuf *d = m && m->sstate ? &m->up_chunk : &st->body;
	return dbuf_put(d, data, len) ? NGHTTP2_ERR_CALLBACK_FAILURE : 0;
}

/* The server's complete answer, as HTTP/1.1 for the proxy */
static void h2_srv_response(struct bridge_h2 *h, struct h2_stream *st)
{
	struct bridge_msg *m = h2_srv_msg(h, st);
	if (!m)
		return;
	if (m->sstate) {
		/* streamed: the payload went to the pump already, only the end and
		 * the trailers are left */
		dbuf_free(&m->strailers);
		if (st->trailers.len)
			dbuf_put(&m->strailers, st->trailers.p, st->trailers.len);
		m->resp_state = 1;
		return;
	}

	struct dbuf r = { 0 };
	char line[96];
	int bad;
	snprintf(line, sizeof(line), "HTTP/1.1 %d %s\r\n", st->status, h2_reason(st->status));
	bad = dbuf_put(&r, line, strlen(line)) ||
	      (st->head.len && dbuf_put(&r, st->head.p, st->head.len));
	/* The trailers (gRPC's grpc-status) ride among the header fields: an
	 * HTTP/1.1 proxy drops chunked trailers, and it shows these, editable.
	 * Their names are kept to make them trailers again for the app. */
	dbuf_free(&m->tnames);
	if (st->trailers.len) {
		bad = bad || dbuf_put(&r, st->trailers.p, st->trailers.len);
		for (const char *p = st->trailers.p, *end = p + st->trailers.len; p < end;) {
			const char *le = memmem(p, (size_t)(end - p), "\r\n", 2);
			const char *colon = memchr(p, ':', (size_t)((le ? le : end) - p));
			if (colon)
				bad = bad || dbuf_put(&m->tnames, p, (size_t)(colon - p)) ||
				      dbuf_put(&m->tnames, "\n", 1);
			p = le ? le + 2 : end;
		}
	}
	if (!st->is_head) {
		snprintf(line, sizeof(line), "content-length: %zu\r\n", st->body.len);
		bad = bad || dbuf_put(&r, line, strlen(line));
	}
	bad = bad || dbuf_put(&r, "\r\n", 2) ||
	      (st->body.len && !st->is_head && dbuf_put(&r, st->body.p, st->body.len));
	if (bad) {
		dbuf_free(&r);
		m->resp_state = -1;
		return;
	}
	dbuf_free(&m->resp);
	m->resp = r;
	m->resp_state = 1;
}

static int h2_direct_answer(struct bridge_h2 *h, struct h2_stream *st, int headers, int end);

static int h2_srv_frame_recv(nghttp2_session *s, const nghttp2_frame *fr, void *user)
{
	if (fr->hd.type == NGHTTP2_GOAWAY) {
		/* the server closes the connection: so does the app's side, the same
		 * way, so that its next requests go on a new connection rather than
		 * to streams this one can no longer open */
		struct bridge_h2 *h = user;
		bridge_log("[bridge] %llu: the server sent GOAWAY (%s, last stream %d): the app "
			   "is told the same", (unsigned long long)h->f->id,
			   nghttp2_http2_strerror(fr->goaway.error_code), fr->goaway.last_stream_id);
		if (!h->goaway)
			nghttp2_submit_goaway(h->app, NGHTTP2_FLAG_NONE,
					      nghttp2_session_get_last_proc_stream_id(h->app),
					      NGHTTP2_NO_ERROR, NULL, 0);
		h->goaway = 1;
		return 0;
	}
	if (fr->hd.type == NGHTTP2_HEADERS || fr->hd.type == NGHTTP2_DATA) {
		struct h2_stream *st = nghttp2_session_get_stream_user_data(s, fr->hd.stream_id);
		if (st && st->direct)
			return h2_direct_answer(user, st, fr->hd.type == NGHTTP2_HEADERS,
						!!(fr->hd.flags & NGHTTP2_FLAG_END_STREAM));
	}
	if (fr->hd.type == NGHTTP2_HEADERS && !(fr->hd.flags & NGHTTP2_FLAG_END_STREAM)) {
		/* the final head of an answer whose body follows: from now on it
		 * may turn out to be a stream (bridge_take_response()) */
		struct h2_stream *st = nghttp2_session_get_stream_user_data(s, fr->hd.stream_id);
		struct bridge_msg *m = h2_srv_msg(user, st);
		if (m && st->status && !st->interim && !st->in_trailers && !m->headed_ms)
			m->headed_ms = bridge_now_ms();
		return 0;
	}
	if ((fr->hd.type != NGHTTP2_HEADERS && fr->hd.type != NGHTTP2_DATA) ||
	    !(fr->hd.flags & NGHTTP2_FLAG_END_STREAM))
		return 0;
	struct h2_stream *st = nghttp2_session_get_stream_user_data(s, fr->hd.stream_id);
	if (st && !st->complete) {
		st->complete = 1;
		h2_srv_response(user, st);
	}
	return 0;
}

static int h2_srv_stream_close(nghttp2_session *s, int32_t id, uint32_t error, void *user)
{
	(void)error;
	struct bridge_h2 *h = user;
	struct h2_stream *st = nghttp2_session_get_stream_user_data(s, id);
	if (st && st->direct) {
		/* the server's half of a direct stream ended before its answer did:
		 * so does the app's */
		if (!st->complete && st->peer)
			nghttp2_submit_rst_stream(h->app, NGHTTP2_FLAG_NONE, st->peer,
						  error ? error : NGHTTP2_CANCEL);
	} else if (st && !st->complete) {
		/* reset by the server, or GOAWAY: delivered, unanswered, never retried
		 * by us. The app gets the server's own reset, as it would without
		 * ePtracer: REFUSED_STREAM tells it the request was not processed and
		 * may go again on a new connection. The proxy gets a 502 saying so. */
		struct bridge_msg *m = h2_srv_msg(h, st);
		if (m) {
			uint32_t code = error ? error : NGHTTP2_INTERNAL_ERROR;
			m->resp_state = -1;
			m->srv_why = code == NGHTTP2_REFUSED_STREAM ?
				"ePtracer: the server refused the stream (REFUSED_STREAM, or beyond "
				"its GOAWAY): not processed, the app retries it" :
				"ePtracer: the server reset the stream before answering; the app "
				"got the same reset";
			bridge_log("[bridge] %llu.%llu: the server reset its stream (%s), the app "
				   "gets the same reset", (unsigned long long)h->f->id,
				   (unsigned long long)m->n, nghttp2_http2_strerror(code));
			if (!m->answered && !m->sstate && m->app_stream &&
			    nghttp2_session_get_stream_user_data(h->app, m->app_stream)) {
				nghttp2_submit_rst_stream(h->app, NGHTTP2_FLAG_NONE, m->app_stream,
							  code);
				m->answered = 1;
			}
		}
	}
	h2_stream_free(st);
	nghttp2_session_set_stream_user_data(s, id, NULL);
	return 0;
}

/* ---- entry points ------------------------------------------------------ */

static int bridge_h2_detect(const uint8_t *b, size_t n)
{
	size_t cmp = n < sizeof(h2_preface) - 1 ? n : sizeof(h2_preface) - 1;
	return cmp >= 3 && memcmp(b, h2_preface, cmp) == 0;
}

static struct bridge_h2 *bridge_h2_new(struct bridge_flow *f)
{
	struct bridge_h2 *h = calloc(1, sizeof(*h));
	nghttp2_session_callbacks *cb = NULL;
	if (!h || nghttp2_session_callbacks_new(&cb) != 0)
		goto fail;
	h->f = f;

	nghttp2_session_callbacks_set_on_begin_headers_callback(cb, h2_app_begin_headers);
	nghttp2_session_callbacks_set_on_header_callback(cb, h2_app_header);
	nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cb, h2_app_data_chunk);
	nghttp2_session_callbacks_set_on_frame_recv_callback(cb, h2_app_frame_recv);
	nghttp2_session_callbacks_set_on_stream_close_callback(cb, h2_app_stream_close);
	if (nghttp2_session_server_new(&h->app, cb, h) != 0)
		goto fail;

	nghttp2_session_callbacks_set_on_begin_headers_callback(cb, h2_srv_begin_headers);
	nghttp2_session_callbacks_set_on_header_callback(cb, h2_srv_header);
	nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cb, h2_srv_data_chunk);
	nghttp2_session_callbacks_set_on_frame_recv_callback(cb, h2_srv_frame_recv);
	nghttp2_session_callbacks_set_on_stream_close_callback(cb, h2_srv_stream_close);
	if (nghttp2_session_client_new(&h->srv, cb, h) != 0)
		goto fail;
	nghttp2_session_callbacks_del(cb);
	cb = NULL;

	nghttp2_settings_entry app_iv[] = {
		{ NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, BRIDGE_FRONT_PARALLEL },
		{ NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, H2_LOCAL_WINDOW },
	};
	nghttp2_settings_entry srv_iv[] = {
		{ NGHTTP2_SETTINGS_ENABLE_PUSH, 0 },
		{ NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, H2_LOCAL_WINDOW },
	};
	if (nghttp2_submit_settings(h->app, NGHTTP2_FLAG_NONE, app_iv, 2) != 0 ||
	    nghttp2_submit_settings(h->srv, NGHTTP2_FLAG_NONE, srv_iv, 2) != 0)
		goto fail;
	nghttp2_session_set_local_window_size(h->app, NGHTTP2_FLAG_NONE, 0, H2_LOCAL_WINDOW);
	nghttp2_session_set_local_window_size(h->srv, NGHTTP2_FLAG_NONE, 0, H2_LOCAL_WINDOW);

	/* our own preface towards the server: the app's went to our app session */
	if (h2_flush(f, h->srv, SPLICE_C2S) != 0)
		goto fail;
	/* An h2 server may speak first: its SETTINGS leave as soon as its
	 * handshake ends, so they can be here before the app's preface. They
	 * open the server session and must not be lost. */
	if (f->resp.len) {
		if (nghttp2_session_mem_recv(h->srv, (const uint8_t *)f->resp.p, f->resp.len) < 0)
			goto fail;
		f->resp.len = 0;
		if (h2_flush(f, h->srv, SPLICE_C2S) != 0)
			goto fail;
	}
	/* and our SETTINGS towards the app, which needs the server key already */
	if (!tls_splice_keyed(f->s, SPLICE_S2C) && tls_splice_prime(f->s, SPLICE_S2C) != 0)
		goto fail;
	if (h2_flush(f, h->app, SPLICE_S2C) != 0)
		goto fail;
	bridge_log("[bridge] %llu: HTTP/2, terminated on both legs", (unsigned long long)f->id);
	return h;
fail:
	if (cb)
		nghttp2_session_callbacks_del(cb);
	bridge_h2_free(h);
	return NULL;
}

static void bridge_h2_free(struct bridge_h2 *h)
{
	if (!h)
		return;
	/* deleting a session closes its streams through the close callback */
	if (h->app)
		nghttp2_session_del(h->app);
	if (h->srv)
		nghttp2_session_del(h->srv);
	free(h);
}

static int bridge_h2_app_data(struct bridge_flow *f, const uint8_t *b, size_t n)
{
	if (nghttp2_session_mem_recv(f->h2->app, b, n) < 0)
		return -1;
	/* a reset from the app may have cancelled a stream towards the server */
	return h2_flush(f, f->h2->app, SPLICE_S2C) || h2_flush(f, f->h2->srv, SPLICE_C2S) ? -1 : 0;
}

static int bridge_h2_server_data(struct bridge_flow *f, const uint8_t *b, size_t n)
{
	if (nghttp2_session_mem_recv(f->h2->srv, b, n) < 0)
		return -1;
	/* a direct stream answers the app from here */
	return h2_flush(f, f->h2->srv, SPLICE_C2S) || h2_flush(f, f->h2->app, SPLICE_S2C) ? -1 : 0;
}

/* The request the proxy released becomes a new stream towards the server */
static int bridge_h2_deliver(struct bridge_flow *f, struct bridge_msg *m,
			     const char *req, size_t len)
{
	struct bridge_h2 *h = f->h2;
	char *copy = malloc(len + 1);
	struct h1_parsed *p = calloc(1, sizeof(*p));
	struct h2_stream *st = calloc(1, sizeof(*st));
	nghttp2_nv *nva = calloc(H2_MAX_FIELDS + 5, sizeof(*nva));
	int rc = -1;
	if (!copy || !p || !st || !nva)
		goto out;
	memcpy(copy, req, len);
	if (h2_parse_h1(copy, len, H1_REQUEST, 0, p) != 0)
		goto out;

	/* "METHOD target HTTP/1.1" */
	char *sp1 = strchr(p->start, ' '), *sp2 = sp1 ? strrchr(p->start, ' ') : NULL;
	if (!sp1 || sp2 == sp1)
		goto out;
	*sp1 = '\0';
	*sp2 = '\0';
	char *method = p->start, *target = sp1 + 1;

	const char *auth = f->authority;
	size_t al = strlen(f->authority);
	for (size_t i = 0; i < p->nf; i++)
		if (h2_is((uint8_t *)p->f[i].name, p->f[i].nl, "host")) {
			auth = p->f[i].value;
			al = p->f[i].vl;
		}
	/* absolute-form, as some proxies rewrite it: split it back */
	if (!strncmp(target, "https://", 8)) {
		char *slash = strchr(target + 8, '/');
		auth = target + 8;
		al = slash ? (size_t)(slash - auth) : strlen(auth);
		target = slash ? slash : "/";
	}

	size_t n = 0;
	nva[n++] = H2_NV(":method", 7, method, strlen(method));
	nva[n++] = H2_NV(":scheme", 7, "https", 5);
	nva[n++] = H2_NV(":authority", 10, auth, al);
	nva[n++] = H2_NV(":path", 5, target, strlen(target));
	for (size_t i = 0; i < p->nf; i++) {
		struct h1_field *fl = &p->f[i];
		if (h2_hop_by_hop(fl->name, fl->nl) || h2_is((uint8_t *)fl->name, fl->nl, "host") ||
		    h2_is((uint8_t *)fl->name, fl->nl, "content-length"))
			continue;
		/* TE is allowed in h2 only as "trailers" (gRPC needs it) */
		if (h2_is((uint8_t *)fl->name, fl->nl, "te") &&
		    !(fl->vl == 8 && !strncasecmp(fl->value, "trailers", 8)))
			continue;
		nva[n++] = H2_NV(fl->name, fl->nl, fl->value, fl->vl);
	}
	char cl[24];
	if (p->body.len || strcmp(method, "GET")) {
		snprintf(cl, sizeof(cl), "%zu", p->body.len);
		nva[n++] = H2_NV("content-length", 14, cl, strlen(cl));
	}

	st->msg = m->n;
	st->is_head = m->is_head;
	st->out = p->body.p;
	st->out_len = p->body.len;
	p->body.p = NULL;
	nghttp2_data_provider prd = { .source.ptr = st, .read_callback = h2_read_body };
	int32_t id = nghttp2_submit_request(h->srv, NULL, nva, n,
					    st->out_len ? &prd : NULL, st);
	if (id < 0)
		goto out;
	st->id = id;
	m->srv_stream = id;
	st = NULL;   /* owned by the session now, freed on stream close */
	rc = h2_flush(f, h->srv, SPLICE_C2S);
out:
	if (p)
		dbuf_free(&p->body);
	h2_stream_free(st);
	free(p);
	free(nva);
	free(copy);
	return rc;
}

/* Was this field one of the server's trailers (moved among the headers for
 * the proxy by h2_srv_response())? Names are lower case on both sides. */
static int h2_trailer_name(const struct bridge_msg *m, const char *name, size_t nl)
{
	for (const char *p = m->tnames.p, *end = p + m->tnames.len; p && p < end;) {
		const char *le = memchr(p, '\n', (size_t)(end - p));
		size_t l = (size_t)((le ? le : end) - p);
		if (l == nl && !memcmp(p, name, nl))
			return 1;
		p = le ? le + 1 : end;
	}
	return 0;
}

/* No new stream can go to the server on this connection (GOAWAY) */
static int bridge_h2_closing(struct bridge_flow *f)
{
	struct bridge_h2 *h = f->h2;
	return h->goaway || !nghttp2_session_check_request_allowed(h->srv);
}

/* m was not sent: the app retries it on a new connection */
static void bridge_h2_refuse_app(struct bridge_flow *f, struct bridge_msg *m)
{
	struct bridge_h2 *h = f->h2;
	if (m->app_stream && nghttp2_session_get_stream_user_data(h->app, m->app_stream)) {
		nghttp2_submit_rst_stream(h->app, NGHTTP2_FLAG_NONE, m->app_stream,
					  NGHTTP2_REFUSED_STREAM);
		h2_flush(f, h->app, SPLICE_S2C);
	}
	m->answered = 1;
	m->srv_why = "ePtracer: the server was closing the app's connection (GOAWAY): "
		     "not sent, the app retries it";
}

/* The proxy's answer goes back on the app's stream */
static int bridge_h2_app_response(struct bridge_flow *f, struct bridge_msg *m,
				  const char *resp, size_t len)
{
	struct bridge_h2 *h = f->h2;
	if (!m->app_stream || m->srv_why)
		return 0;   /* the app already had the server's reset */
	struct h2_stream *st = nghttp2_session_get_stream_user_data(h->app, m->app_stream);
	if (!st)
		return 0;   /* the app reset that stream: nobody to answer */

	char *copy = malloc(len + 1);
	struct h1_parsed *p = calloc(1, sizeof(*p));
	nghttp2_nv *nva = calloc(H2_MAX_FIELDS + 2, sizeof(*nva));
	int rc = -1, status = 0;
	if (!copy || !p || !nva)
		goto out;
	memcpy(copy, resp, len);
	if (h2_parse_h1(copy, len, H1_RESPONSE, m->is_head, p) != 0 ||
	    h2_status_ok(p->start, &status) != 0)
		goto out;
	if (status / 100 == 1) {
		rc = 0;   /* interim answers are not relayed to the app */
		goto out;
	}

	char sbuf[8], cl[24];
	snprintf(sbuf, sizeof(sbuf), "%d", status);
	size_t n = 0;
	nva[n++] = H2_NV(":status", 7, sbuf, strlen(sbuf));
	for (size_t i = 0; i < p->nf; i++) {
		struct h1_field *fl = &p->f[i];
		if (h2_hop_by_hop(fl->name, fl->nl) ||
		    (h2_is((uint8_t *)fl->name, fl->nl, "content-length") && !m->is_head))
			continue;
		if (h2_trailer_name(m, fl->name, fl->nl) && p->nt < H2_MAX_FIELDS) {
			/* a server trailer carried among the headers: a trailer again */
			p->t[p->nt++] = *fl;
			continue;
		}
		nva[n++] = H2_NV(fl->name, fl->nl, fl->value, fl->vl);
	}
	if (!m->is_head) {
		snprintf(cl, sizeof(cl), "%zu", p->body.len);
		nva[n++] = H2_NV("content-length", 14, cl, strlen(cl));
	}

	free(st->out);
	st->out = m->is_head ? NULL : p->body.p;
	st->out_len = m->is_head ? 0 : p->body.len;
	st->out_off = 0;
	if (!m->is_head)
		p->body.p = NULL;
	if (p->nt && h2_keep_trailers(st, p->t, p->nt) != 0)
		goto out;
	nghttp2_data_provider prd = { .source.ptr = st, .read_callback = h2_read_body };
	if (nghttp2_submit_response(h->app, m->app_stream, nva, n,
				    st->out_len || st->n_out_trailers ? &prd : NULL) != 0)
		goto out;
	rc = h2_flush(f, h->app, SPLICE_S2C);
out:
	if (p)
		dbuf_free(&p->body);
	free(p);
	free(nva);
	free(copy);
	return rc;
}

/* ---- answers as they come ---------------------------------------------- */

/* The app's stream m is answered on, if the app still has it */
static struct h2_stream *h2_app_stream(struct bridge_flow *f, struct bridge_msg *m)
{
	if (!f->h2 || !m->app_stream)
		return NULL;
	return nghttp2_session_get_stream_user_data(f->h2->app, m->app_stream);
}

/* An HTTP/1.1 head opens the app's stream; its body follows as it comes */
static int bridge_h2_app_stream_begin(struct bridge_flow *f, struct bridge_msg *m,
				      const char *head, size_t len)
{
	struct h2_stream *st = h2_app_stream(f, m);
	if (!st)
		return 0;   /* the app reset that stream: nobody to answer */

	char *copy = malloc(len + 1);
	struct h1_field *fl = calloc(H2_MAX_FIELDS, sizeof(*fl));
	nghttp2_nv *nva = calloc(H2_MAX_FIELDS + 1, sizeof(*nva));
	size_t nf = 0, n = 0;
	int rc = -1, status = 0;
	if (!copy || !fl || !nva || len < 4)
		goto out;
	memcpy(copy, head, len);
	copy[len] = '\0';
	char *eol = strstr(copy, "\r\n");
	if (!eol)
		goto out;
	*eol = '\0';
	if (h2_status_ok(copy, &status) != 0 ||
	    h2_fields(eol + 2, copy + len - 2, fl, &nf) != 0)
		goto out;

	char sbuf[8];
	snprintf(sbuf, sizeof(sbuf), "%d", status);
	nva[n++] = H2_NV(":status", 7, sbuf, strlen(sbuf));
	for (size_t i = 0; i < nf; i++) {
		/* the length is not known up front: the stream's end tells it */
		if (h2_hop_by_hop(fl[i].name, fl[i].nl) ||
		    h2_is((uint8_t *)fl[i].name, fl[i].nl, "content-length"))
			continue;
		nva[n++] = H2_NV(fl[i].name, fl[i].nl, fl[i].value, fl[i].vl);
	}

	free(st->out);
	st->out = NULL;
	st->out_len = st->out_off = 0;
	st->sout.len = 0;
	st->seof = 0;
	nghttp2_data_provider prd = { .source.ptr = st, .read_callback = h2_read_stream };
	if (nghttp2_submit_response(f->h2->app, m->app_stream, nva, n, &prd) != 0)
		goto out;
	rc = h2_flush(f, f->h2->app, SPLICE_S2C);
out:
	free(copy);
	free(fl);
	free(nva);
	return rc;
}

static int bridge_h2_app_stream_data(struct bridge_flow *f, struct bridge_msg *m,
				     const char *p, size_t n)
{
	struct h2_stream *st = h2_app_stream(f, m);
	if (!st)
		return 0;
	if (dbuf_put(&st->sout, p, n) != 0)
		return -1;
	nghttp2_session_resume_data(f->h2->app, m->app_stream);
	return h2_flush(f, f->h2->app, SPLICE_S2C);
}

/* The end, with the trailers ("name: value\r\n" lines, gRPC's status) if any */
static int bridge_h2_app_stream_end(struct bridge_flow *f, struct bridge_msg *m,
				    const char *trailers, size_t tlen)
{
	struct h2_stream *st = h2_app_stream(f, m);
	if (!st)
		return 0;
	if (tlen) {
		char *copy = malloc(tlen + 2);
		struct h1_field *t = calloc(H2_MAX_FIELDS, sizeof(*t));
		size_t nt = 0;
		int bad = !copy || !t;
		if (!bad) {
			memcpy(copy, trailers, tlen);
			bad = h2_fields(copy, copy + tlen, t, &nt) != 0;
			free(st->trailer_store);
			free(st->out_trailers);
			st->trailer_store = NULL;
			st->out_trailers = NULL;
			st->n_out_trailers = 0;
			bad = bad || (nt && h2_keep_trailers(st, t, nt) != 0);
		}
		free(copy);
		free(t);
		if (bad)
			return -1;
	}
	st->seof = 1;
	nghttp2_session_resume_data(f->h2->app, m->app_stream);
	return h2_flush(f, f->h2->app, SPLICE_S2C);
}

static void bridge_h2_app_stream_abort(struct bridge_flow *f, struct bridge_msg *m)
{
	if (!h2_app_stream(f, m))
		return;
	nghttp2_submit_rst_stream(f->h2->app, NGHTTP2_FLAG_NONE, m->app_stream,
				  NGHTTP2_INTERNAL_ERROR);
	if (h2_flush(f, f->h2->app, SPLICE_S2C) != 0)
		f->fail = 1;
}

/*
 * The server's answer to m is to be streamed: its head as the proxy gets it
 * (chunked, so trailers can follow the body), and from now on its payload goes
 * to m->up_chunk, starting with what came so far.
 */
static int bridge_h2_stream_head(struct bridge_flow *f, struct bridge_msg *m, struct dbuf *head)
{
	struct h2_stream *st = m->srv_stream ?
		nghttp2_session_get_stream_user_data(f->h2->srv, m->srv_stream) : NULL;
	if (!st || !st->status)
		return -1;
	char line[96];
	snprintf(line, sizeof(line), "HTTP/1.1 %d %s\r\n", st->status, h2_reason(st->status));
	if (dbuf_put(head, line, strlen(line)) ||
	    (st->head.len && dbuf_put(head, st->head.p, st->head.len)) ||
	    dbuf_put(head, "transfer-encoding: chunked\r\n\r\n", 30))
		return -1;
	if (st->body.len && dbuf_put(&m->up_chunk, st->body.p, st->body.len))
		return -1;
	dbuf_free(&st->body);
	return 0;
}

/* Cancel the server's stream of m: nobody wants the rest of its answer */
static void bridge_h2_cancel_srv(struct bridge_flow *f, struct bridge_msg *m)
{
	if (!f->h2 || !m->srv_stream)
		return;
	nghttp2_submit_rst_stream(f->h2->srv, NGHTTP2_FLAG_NONE, m->srv_stream, NGHTTP2_CANCEL);
	if (h2_flush(f, f->h2->srv, SPLICE_C2S) != 0)
		f->fail = 1;
}

/* ---- requests that do not end: relayed directly ----------------------- */

/* Header lines "name: value\r\n" (names lower case) as nghttp2 fields */
static int h2_lines_nv(char *copy, size_t len, struct h1_field *fl, nghttp2_nv *nva, size_t *n,
		       size_t cap)
{
	size_t nf = 0;
	if (len && h2_fields(copy, copy + len, fl, &nf) != 0)
		return -1;
	for (size_t i = 0; i < nf && *n < cap; i++)
		if (!h2_hop_by_hop(fl[i].name, fl[i].nl))
			nva[(*n)++] = H2_NV(fl[i].name, fl[i].nl, fl[i].value, fl[i].vl);
	return 0;
}

/* The server's answer on a direct stream, to the app's half as it comes */
static int h2_direct_answer(struct bridge_h2 *h, struct h2_stream *st, int headers, int end)
{
	struct h2_stream *peer = st->peer ?
		nghttp2_session_get_stream_user_data(h->app, st->peer) : NULL;
	if (end)
		st->complete = 1;
	if (!peer)
		return 0;   /* the app reset its half */

	if (headers && !st->headed && !st->interim && st->status) {
		/* the answer's head opens the app's half */
		char sbuf[8];
		char *copy = malloc(st->head.len + 1);
		struct h1_field *fl = calloc(H2_MAX_FIELDS, sizeof(*fl));
		nghttp2_nv *nva = calloc(H2_MAX_FIELDS + 1, sizeof(*nva));
		size_t n = 0;
		int rc = -1;
		if (copy && fl && nva) {
			memcpy(copy, st->head.p ? st->head.p : "", st->head.len);
			snprintf(sbuf, sizeof(sbuf), "%d", st->status);
			nva[n++] = H2_NV(":status", 7, sbuf, strlen(sbuf));
			if (h2_lines_nv(copy, st->head.len, fl, nva, &n, H2_MAX_FIELDS + 1) == 0) {
				st->headed = 1;
				peer->seof = end;
				nghttp2_data_provider prd = { .source.ptr = peer,
							      .read_callback = h2_read_stream };
				rc = nghttp2_submit_response(h->app, st->peer, nva, n, &prd);
			}
		}
		free(copy);
		free(fl);
		free(nva);
		if (rc != 0)
			nghttp2_submit_rst_stream(h->app, NGHTTP2_FLAG_NONE, st->peer,
						  NGHTTP2_INTERNAL_ERROR);
		return 0;
	}
	if (end && st->headed) {
		/* the end, after the payload; with the trailers (grpc-status) if any */
		if (st->trailers.len && !peer->n_out_trailers) {
			char *copy = malloc(st->trailers.len + 1);
			struct h1_field *t = calloc(H2_MAX_FIELDS, sizeof(*t));
			size_t nt = 0;
			if (copy && t) {
				memcpy(copy, st->trailers.p, st->trailers.len);
				if (h2_fields(copy, copy + st->trailers.len, t, &nt) == 0 && nt)
					h2_keep_trailers(peer, t, nt);
			}
			free(copy);
			free(t);
		}
		peer->seof = 1;
		nghttp2_session_resume_data(h->app, st->peer);
	}
	return 0;
}

/*
 * An app request whose body has not ended, and whose app has sent nothing for
 * BRIDGE_STREAM_AFTER_MS: a client or bidirectional stream (gRPC), which would
 * wait forever for the end the proxy needs before it forwards anything. It
 * goes to the server directly, on the app's session, both halves passed on as
 * they come. Never handed to the proxy, it reaches the server once.
 */
static void h2_go_direct(struct bridge_h2 *h, struct h2_stream *st)
{
	struct bridge_flow *f = h->f;
	struct h2_stream *srv = calloc(1, sizeof(*srv));
	char *copy = malloc(st->head.len + st->cookie.len + 16);
	struct h1_field *fl = calloc(H2_MAX_FIELDS, sizeof(*fl));
	nghttp2_nv *nva = calloc(H2_MAX_FIELDS + 6, sizeof(*nva));
	size_t n = 0;
	int32_t id = -1;

	h2_open_remove(h, st);
	if (!srv || !copy || !fl || !nva || !st->method[0] || !st->path.len)
		goto out;
	const char *auth = st->authority.len ? st->authority.p : f->authority;
	size_t al = st->authority.len ? st->authority.len : strlen(f->authority);
	nva[n++] = H2_NV(":method", 7, st->method, strlen(st->method));
	nva[n++] = H2_NV(":scheme", 7, "https", 5);
	nva[n++] = H2_NV(":authority", 10, auth, al);
	nva[n++] = H2_NV(":path", 5, st->path.p, st->path.len);
	memcpy(copy, st->head.p ? st->head.p : "", st->head.len);
	if (h2_lines_nv(copy, st->head.len, fl, nva, &n, H2_MAX_FIELDS + 5) != 0)
		goto out;
	if (st->cookie.len)
		nva[n++] = H2_NV("cookie", 6, st->cookie.p, st->cookie.len);

	srv->direct = 1;
	srv->peer = st->id;
	srv->sout = st->body;            /* what the app sent so far */
	memset(&st->body, 0, sizeof(st->body));
	srv->seof = st->complete;
	nghttp2_data_provider prd = { .source.ptr = srv, .read_callback = h2_read_stream };
	id = nghttp2_submit_request(h->srv, NULL, nva, n, &prd, srv);
	if (id > 0) {
		srv->id = id;
		st->direct = 1;
		st->peer = id;
		srv = NULL;   /* the session's now */
		char p[512];
		snprintf(p, sizeof(p), "%.*s", (int)(st->path.len < 500 ? st->path.len : 500), st->path.p);
		bridge_count(&bridge_stats.client_streams);
		bridge_log("[bridge] %llu: %s %.*s%s: the app keeps sending on it (a bidirectional "
			   "stream?): relayed to the server directly, as it comes — NOT through "
			   "the proxy", (unsigned long long)f->id, st->method, (int)al, auth, p);
	}
out:
	if (id <= 0)
		nghttp2_submit_rst_stream(h->app, NGHTTP2_FLAG_NONE, st->id, NGHTTP2_REFUSED_STREAM);
	h2_stream_free(srv);
	free(copy);
	free(fl);
	free(nva);
}

/* Called often by the flow (with f->lock held): requests gone quiet */
static void bridge_h2_tick(struct bridge_flow *f)
{
	struct bridge_h2 *h = f->h2;
	if (!h || !h->open)
		return;
	uint64_t now = bridge_now_ms();
	int moved = 0;
	for (struct h2_stream *st = h->open, *next; st; st = next) {
		next = st->next_open;
		if (!st->complete && !st->direct && now - st->begun_ms >= BRIDGE_STREAM_AFTER_MS) {
			h2_go_direct(h, st);
			moved = 1;
		}
	}
	if (moved && (h2_flush(f, h->srv, SPLICE_C2S) || h2_flush(f, h->app, SPLICE_S2C)))
		f->fail = 1;
}
