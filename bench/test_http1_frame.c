/*
 * Test for src/tracers/http1_frame.c. Build/run: bench/run_unit.sh
 */

#include "http1_frame.h"

#include <stdio.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, msg) do {                                           \
	if (cond) { printf("  ok   %s\n", msg); }                      \
	else      { printf("  FAIL %s\n", msg); g_fail++; }           \
} while (0)

struct got {
	char data[64], tr[64];
	size_t dl, tl;
};

static void collect_d(void *u, const char *p, size_t n)
{
	struct got *g = u;
	if (g->dl + n <= sizeof(g->data)) {
		memcpy(g->data + g->dl, p, n);
		g->dl += n;
	}
}

static void collect_t(void *u, const char *p, size_t n)
{
	struct got *g = u;
	if (g->tl + n <= sizeof(g->tr)) {
		memcpy(g->tr + g->tl, p, n);
		g->tl += n;
	}
}

static enum h1_result frame_req(const char *s, struct h1_info *i)
{
	return h1_frame(s, strlen(s), H1_REQUEST, 0, i);
}

int main(void)
{
	struct h1_info i;
	printf("[requests]\n");
	const char *get = "GET /a HTTP/1.1\r\nHost: x\r\n\r\nGET /b HTTP/1.1\r\n";
	CHECK(frame_req(get, &i) == H1_COMPLETE && i.total == 28 && !strcmp(i.method, "GET"),
	      "GET without body ends at the head (pipelined next one left alone)");

	const char *post = "POST /p HTTP/1.1\r\nContent-Length: 5\r\n\r\nhel";
	CHECK(frame_req(post, &i) == H1_INCOMPLETE, "Content-Length body not complete yet");
	const char *post2 = "POST /p HTTP/1.1\r\nContent-Length: 5\r\n\r\nhelloEXTRA";
	CHECK(frame_req(post2, &i) == H1_COMPLETE && i.total == strlen(post2) - 5,
	      "Content-Length body complete, extra bytes excluded");

	const char *chunk = "POST /c HTTP/1.1\r\nTransfer-Encoding: gzip, chunked\r\n"
			    "Content-Length: 999\r\n\r\n4\r\nwiki\r\n5;ext=1\r\npedia\r\n0\r\nX-T: 1\r\n\r\n";
	CHECK(frame_req(chunk, &i) == H1_COMPLETE && i.total == strlen(chunk),
	      "chunked (wins over Content-Length) with extension and trailer");
	const char *chunk_part = "POST /c HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nwi";
	CHECK(frame_req(chunk_part, &i) == H1_INCOMPLETE, "partial chunk");

	const char *dup_cl = "POST /x HTTP/1.1\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\nabcd";
	CHECK(frame_req(dup_cl, &i) == H1_INVALID, "conflicting Content-Length refused (smuggling)");
	CHECK(frame_req("POST /x HTTP/1.1\r\nContent-Length: -1\r\n\r\nab", &i) == H1_INVALID,
	      "negative Content-Length refused (strtoull would wrap it)");
	CHECK(frame_req("POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"
			"ffffffffffffffff\r\nAAAA\r\n0\r\n\r\n", &i) == H1_INVALID,
	      "chunk size beyond any buffer refused");
	CHECK(frame_req("POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"
			"\r\n   ", &i) == H1_INVALID,
	      "chunk size line without digits refused");
	CHECK(frame_req("POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", &i) ==
	      H1_COMPLETE && i.chunked, "chunked framing reported to the caller");
	CHECK(frame_req("POST /x HTTP/1.1\r\nTransfer-Encoding: xchunkedx\r\nContent-Length: 0\r\n\r\n",
			&i) == H1_COMPLETE && !i.chunked,
	      "a token merely containing 'chunked' is not chunked");
	CHECK(frame_req("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", &i) == H1_INVALID,
	      "HTTP/2 preface is not HTTP/1.x");
	CHECK(frame_req("\x16\x03\x01\x02\x00", &i) == H1_INCOMPLETE ||
	      frame_req("\x16\x03\x01\x02\x00\r\n\r\n", &i) == H1_INVALID,
	      "binary garbage is not a request");

	CHECK(frame_req("\x08\x01\x12\x04ping", &i) == H1_INVALID,
	      "a binary protocol is told apart from its first bytes, no head awaited");
	CHECK(frame_req("{\"op\":1}", &i) == H1_INVALID, "JSON over TLS is not a request");
	CHECK(frame_req("GE", &i) == H1_INCOMPLETE && frame_req("GET", &i) == H1_INCOMPLETE,
	      "the start of a method waits for more");
	CHECK(frame_req("ABCDEFGHIJKLMNOPQ", &i) == H1_INVALID, "no method is 16 letters long");
	CHECK(h1_frame("HTT", 3, H1_RESPONSE, 0, &i) == H1_INCOMPLETE &&
	      h1_frame("\x17\x03", 2, H1_RESPONSE, 0, &i) == H1_INVALID,
	      "a response must start with HTTP/1.");

	printf("[responses]\n");
	const char *r204 = "HTTP/1.1 204 No Content\r\nContent-Length: 10\r\n\r\n";
	CHECK(h1_frame(r204, strlen(r204), H1_RESPONSE, 0, &i) == H1_COMPLETE &&
	      i.total == strlen(r204) && i.status == 204, "204 has no body");
	const char *rhead = "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n";
	CHECK(h1_frame(rhead, strlen(rhead), H1_RESPONSE, 1, &i) == H1_COMPLETE &&
	      i.total == strlen(rhead), "response to HEAD has no body");
	CHECK(h1_frame(rhead, strlen(rhead), H1_RESPONSE, 0, &i) == H1_INCOMPLETE,
	      "same response to GET waits for its 10 bytes");
	const char *rclose = "HTTP/1.0 200 OK\r\n\r\nbody...";
	CHECK(h1_frame(rclose, strlen(rclose), H1_RESPONSE, 0, &i) == H1_UNTIL_CLOSE,
	      "no length: delimited by close");

	printf("[body as it comes]\n");
	{
		/* a chunked stream fed one byte at a time, as the worst network would */
		const char *s = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
				"4\r\nwiki\r\n5;x=1\r\npedia\r\n0\r\ngrpc-status: 0\r\nx-t: 1\r\n\r\nNEXT";
		enum h1_result r = h1_frame(s, 48, H1_RESPONSE, 0, &i);
		struct h1_body b;
		h1_body_start(&b, r, &i);
		struct got byte = { 0 };
		char pend[256];
		size_t plen = 0, pos = i.head_len, total = strlen(s);
		int bad = 0;
		while (pos < total && !b.done) {
			pend[plen++] = s[pos++];
			long c = h1_body_feed(&b, pend, plen, collect_d, collect_t, &byte);
			if (c < 0) {
				bad = 1;
				break;
			}
			memmove(pend, pend + c, plen - (size_t)c);
			plen -= (size_t)c;
		}
		CHECK(!bad && b.done && r == H1_INCOMPLETE && b.mode == H1B_CHUNKED,
		      "chunked fed byte by byte: ends after the trailers");
		CHECK(pos == total - 4 && plen == 0, "stops right before the next message");
		CHECK(byte.dl == 9 && !memcmp(byte.data, "wikipedia", 9) &&
		      byte.tl == 24 && !memcmp(byte.tr, "grpc-status: 0\r\nx-t: 1\r\n", 24),
		      "byte by byte: payload de-chunked, trailers whole");

		struct h1_body b2;
		struct got whole = { 0 };
		h1_body_start(&b2, r, &i);
		long c = h1_body_feed(&b2, s + i.head_len, total - i.head_len, collect_d, NULL, &whole);
		CHECK(c == (long)(total - i.head_len - 4) && b2.done,
		      "the whole chunked body in one go");
		CHECK(whole.dl == 9 && !memcmp(whole.data, "wikipedia", 9),
		      "payload de-chunked (wikipedia)");
	}
	{
		const char *s = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
				"3\r\nabc\r\n0\r\ngrpc-status: 0\r\n\r\n";
		enum h1_result r = h1_frame(s, strlen(s), H1_RESPONSE, 0, &i);
		struct h1_body b;
		h1_body_start(&b, r, &i);
		struct got got = { 0 };
		size_t blen = strlen(s) - i.head_len;
		/* the trailers arrive in two pieces: nothing until they are whole */
		long c1 = h1_body_feed(&b, s + i.head_len, blen - 5, collect_d, collect_t, &got);
		CHECK(c1 > 0 && !b.done && got.tl == 0, "partial trailers wait");
		long c2 = h1_body_feed(&b, s + i.head_len + c1, blen - (size_t)c1,
				       collect_d, collect_t, &got);
		CHECK(b.done && (size_t)(c1 + c2) == blen, "trailers complete: done");
		CHECK(got.tl == 16 && !memcmp(got.tr, "grpc-status: 0\r\n", 16),
		      "trailer lines handed over (grpc-status)");
	}
	{
		const char *s = "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nabcdefNEXT";
		enum h1_result r = h1_frame(s, 40, H1_RESPONSE, 0, &i);
		struct h1_body b;
		h1_body_start(&b, r, &i);
		long c1 = h1_body_feed(&b, s + i.head_len, 2, NULL, NULL, NULL);
		long c2 = h1_body_feed(&b, s + i.head_len + 2, strlen(s) - i.head_len - 2,
				       NULL, NULL, NULL);
		CHECK(r == H1_INCOMPLETE && c1 == 2 && c2 == 4 && b.done,
		      "Content-Length counted down across calls, next message left alone");

		const char *u = "HTTP/1.1 200 OK\r\n\r\ndata";
		r = h1_frame(u, strlen(u), H1_RESPONSE, 0, &i);
		h1_body_start(&b, r, &i);
		CHECK(b.mode == H1B_CLOSE && h1_body_feed(&b, "data", 4, NULL, NULL, NULL) == 4 &&
		      !b.done, "no length: everything belongs to it, never done by itself");

		const char *bad = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n";
		r = h1_frame(bad, strlen(bad), H1_RESPONSE, 0, &i);
		h1_body_start(&b, r, &i);
		CHECK(h1_body_feed(&b, bad + i.head_len, 4, NULL, NULL, NULL) == -1,
		      "a chunk size that is not hex is refused");
	}

	printf("\n%s (%d failure%s)\n", g_fail ? "FAILED" : "PASSED",
	       g_fail, g_fail == 1 ? "" : "s");
	return g_fail ? 1 : 0;
}
