/*
 * Test for src/tracers/json_out.c. Build/run: bench/run_unit.sh
 */

#include "json_out.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int g_fail = 0;

#define CHECK(cond, msg) do {                                           \
	if (cond) { printf("  ok   %s\n", msg); }                      \
	else      { printf("  FAIL %s\n", msg); g_fail++; }           \
} while (0)

static int escapes_to(const char *in, size_t n, const char *want)
{
	char *buf = NULL;
	size_t len = 0, cap = 0;
	int ok;

	if (json_escape_append(&buf, &len, &cap, in, n) < 0)
		return 0;
	ok = strcmp(buf, want) == 0;
	if (!ok)
		printf("       got %s, want %s\n", buf, want);
	free(buf);
	return ok;
}

static char out[8192];
static int rd;

/* the lines written since the last call */
static const char *drain(void)
{
	ssize_t n = read(rd, out, sizeof(out) - 1);

	out[n > 0 ? n : 0] = '\0';
	return out;
}

int main(void)
{
	struct json_ev e;
	int p[2];

	CHECK(escapes_to("plain", 5, "\"plain\""), "plain text is left as it is");
	CHECK(escapes_to("a\"b\\c", 5, "\"a\\\"b\\\\c\""), "quote and backslash are escaped");
	CHECK(escapes_to("l1\nl2\r\t\x01", 8, "\"l1\\nl2\\r\\t\\u0001\""), "control characters are escaped");
	CHECK(escapes_to("caf\xc3\xa9 \xe2\x82\xac \xf0\x9f\x98\x80", 14,
			 "\"caf\xc3\xa9 \xe2\x82\xac \xf0\x9f\x98\x80\""), "valid UTF-8 passes through");
	CHECK(escapes_to("a\xff" "b", 3, "\"a\\ufffdb\""), "a byte that is not UTF-8 becomes U+FFFD");
	CHECK(escapes_to("\xc0\xaf", 2, "\"\\ufffd\\ufffd\""), "an overlong form is refused");
	CHECK(escapes_to("\xed\xa0\x80", 3, "\"\\ufffd\\ufffd\\ufffd\""), "a UTF-16 surrogate is refused");
	CHECK(escapes_to("\xe2\x82", 2, "\"\\ufffd\\ufffd\""), "a truncated sequence is refused");
	CHECK(escapes_to("a\0b", 3, "\"a\\u0000b\""), "an embedded NUL is escaped");

	CHECK(!json_out_enabled(), "the stream is off before json_out_start");
	signal(SIGPIPE, SIG_IGN);   /* as in eptracer: EPIPE, not a kill */
	fflush(stdout);             /* what is buffered belongs to the terminal */
	if (pipe(p) < 0 || dup2(p[1], STDOUT_FILENO) < 0)
		return 1;
	rd = p[0];
	/* from here on CHECK prints to stderr: fd 1 is the stream */
	CHECK(json_out_start() == 0 && json_out_enabled(), "json_out_start takes stdout over");

	json_begin(&e, "probe", 42);
	json_str(&e, "s", "x");
	json_int(&e, "i", -3);
	json_uint(&e, "u", 18446744073709551615ULL);
	json_hex(&e, "h", 0xdeadbeef);
	json_bool(&e, "b", 1);
	json_null(&e, "z");
	json_str(&e, "n", NULL);
	json_obj_begin(&e, "o");
	json_obj_end(&e);
	json_arr_begin(&e, "a");
	json_str(&e, NULL, "p");
	json_obj_begin(&e, NULL);
	json_int(&e, "k", 1);
	json_obj_end(&e);
	json_arr_begin(&e, NULL);
	json_arr_end(&e);
	json_arr_end(&e);
	CHECK(json_emit(&e) == 0, "an event is emitted");
	CHECK(strcmp(drain(), "{\"v\":1,\"seq\":1,\"ts\":42,\"type\":\"probe\",\"s\":\"x\",\"i\":-3,"
		     "\"u\":18446744073709551615,\"h\":\"0xdeadbeef\",\"b\":true,\"z\":null,\"n\":null,"
		     "\"o\":{},\"a\":[\"p\",{\"k\":1},[]]}\n") == 0, "fields, nesting and separators");

	json_begin(&e, "b64", 1);
	json_b64(&e, "e0", "", 0);
	json_b64(&e, "e1", "f", 1);
	json_b64(&e, "e2", "fo", 2);
	json_b64(&e, "e3", "foo", 3);
	json_b64(&e, "e6", "foobar", 6);
	json_b64(&e, "bin", "\x00\xff\xfe", 3);
	json_emit(&e);
	CHECK(strcmp(drain(), "{\"v\":1,\"seq\":2,\"ts\":1,\"type\":\"b64\",\"e0\":\"\",\"e1\":\"Zg==\","
		     "\"e2\":\"Zm8=\",\"e3\":\"Zm9v\",\"e6\":\"Zm9vYmFy\",\"bin\":\"AP/+\"}\n") == 0,
	      "base64 (RFC 4648 vectors)");

	printf("  this line goes to stderr, not into the stream\n");
	fflush(stdout);
	json_begin(&e, "probe", 7);
	json_emit(&e);
	CHECK(strcmp(drain(), "{\"v\":1,\"seq\":3,\"ts\":7,\"type\":\"probe\"}\n") == 0,
	      "stdout prints no longer reach the stream; seq goes on");
	CHECK(json_count_total() == 3, "events are counted");

	close(p[0]);
	json_begin(&e, "probe", 8);
	CHECK(json_emit(&e) < 0 && json_out_broken(), "a closed reader marks the stream broken");

	printf("\n%s (%d failure%s)\n", g_fail ? "FAILED" : "PASSED", g_fail, g_fail == 1 ? "" : "s");
	return g_fail ? 1 : 0;
}
