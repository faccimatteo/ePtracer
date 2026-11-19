/*
 * HTTP/1.1 message framing for the proxy bridge (include/splice_bridge.h).
 *
 * The bridge works one whole message at a time: a request from the app goes to
 * the proxy whole; a request coming back from the proxy is
 * delivered to the server only when it is complete; a response is routed to
 * whoever is waiting for it once it is complete. All of that needs to know
 * where a message ends, which is what this does — over a buffer, without state,
 * so that it is trivially testable and cannot get out of sync. A response that
 * does not end soon (a stream) is the exception: its body is followed as it
 * comes by h1_body_feed(), whose only state is where it is in the framing.
 *
 * Framing follows RFC 9112 §6: Transfer-Encoding chunked wins over
 * Content-Length; a request with neither has no body; a response to HEAD, a
 * 1xx, 204 or 304 has no body; any other response with neither is delimited by
 * the end of the connection.
 *
 * (tracers/http_message.c frames too, but for the display of captured chunks;
 * it owns per-connection state fed by BPF events, which does not fit here.)
 */

#ifndef EPTRACER_HTTP1_FRAME_H
#define EPTRACER_HTTP1_FRAME_H

#include <stddef.h>

/* Longest header block accepted before calling the stream broken */
#define H1_MAX_HEAD (64 * 1024)

enum h1_kind {
	H1_REQUEST  = 0,
	H1_RESPONSE = 1,
};

enum h1_result {
	H1_INCOMPLETE  = 0,   /* need more bytes */
	H1_COMPLETE    = 1,   /* *total is the message length */
	H1_UNTIL_CLOSE = 2,   /* response body runs to the end of the connection */
	H1_INVALID     = -1,  /* not HTTP/1.x, or malformed */
};

struct h1_info {
	size_t head_len;      /* start line + headers + blank line */
	size_t total;         /* whole message, valid when H1_COMPLETE */
	int    status;        /* responses */
	char   method[16];    /* requests */
	int    is_head;       /* request method is HEAD */
	int    chunked;       /* body framed by Transfer-Encoding: chunked */
};

/*
 * Frame the message at the start of buf. For a response, `request_was_head`
 * tells whether it answers a HEAD (no body whatever the headers say).
 */
enum h1_result h1_frame(const char *buf, size_t len, enum h1_kind kind,
			int request_was_head, struct h1_info *info);

/*
 * The body of a message passed on as it comes, not whole: a response that
 * does not end (a gRPC or SSE stream) or ends late (a long download). It
 * takes over once h1_frame() has seen the whole head; its state is the only
 * thing kept between calls.
 */
enum h1_body_mode {
	H1B_LENGTH,    /* Content-Length, or no body at all */
	H1B_CHUNKED,
	H1B_CLOSE,     /* delimited by the end of the connection */
};

struct h1_body {
	enum h1_body_mode mode;
	unsigned long long left;   /* LENGTH: bytes to go; CHUNKED: of this chunk */
	int cstate;                /* CHUNKED: 0 size line, 1 data, 2 its CRLF, 3 trailers */
	int done;
};

typedef void (*h1_body_emit)(void *user, const char *p, size_t n);

/* r and info: what h1_frame() returned for the message, its head complete */
void h1_body_start(struct h1_body *b, enum h1_result r, const struct h1_info *info);

/*
 * Consume from buf what belongs to the body. The payload it carries goes to
 * data(), and the trailer lines of a chunked body ("name: value\r\n" each) to
 * trailers(), once all of them are in; either may be NULL. Returns the bytes
 * consumed: fewer than len when a chunk-size line or the trailers are not
 * complete yet (keep the rest and call again with more) or when the message
 * ended (b->done: the rest belongs to the next one). -1: bad framing.
 * H1B_CLOSE consumes everything and is never done by itself.
 */
long h1_body_feed(struct h1_body *b, const char *buf, size_t len, h1_body_emit data,
		  h1_body_emit trailers, void *user);

#endif /* EPTRACER_HTTP1_FRAME_H */
