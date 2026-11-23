/*
 * json_out.c
 *
 * The --json event stream: a small NDJSON writer, with no dependency so the
 * static build stays as it is. See include/json_out.h for the interface and
 * docs/design/machine-interface.md for the events.
 */
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "json_out.h"

#define JSON_TYPES_MAX 32

static int json_fd = -1;
static int json_broken;          /* the reader went away (EPIPE) */
static unsigned long long json_seq;
static pthread_mutex_t json_lock = PTHREAD_MUTEX_INITIALIZER;
static struct {
	const char        *type;
	unsigned long long n;
} json_types[JSON_TYPES_MAX];
static unsigned long long json_total;
static size_t json_body_cap = JSON_BODY_MAX_DEFAULT;
/* CLOCK_REALTIME - CLOCK_BOOTTIME */
static int64_t json_boot_offset_ns;

int json_out_start(void)
{
	int fd = fcntl(STDOUT_FILENO, F_DUPFD_CLOEXEC, 3);

	if (fd < 0)
		return -1;
	fflush(stdout);
	/* stdout is the stream's alone from now on: whatever else prints there
	 * (and a spawned child, which inherits fd 1) lands on stderr */
	if (dup2(STDERR_FILENO, STDOUT_FILENO) < 0) {
		close(fd);
		return -1;
	}
	json_fd = fd;
	json_boot_to_wall(1);   /* fixes the clock offset */
	return 0;
}

void json_set_body_max(size_t n)
{
	json_body_cap = n;
}

size_t json_body_max(void)
{
	return json_body_cap;
}

int json_out_enabled(void)
{
	return json_fd >= 0;
}

int json_out_broken(void)
{
	return json_broken;
}

uint64_t json_now_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_REALTIME, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

uint64_t json_boot_to_wall(uint64_t boot_ns)
{
	if (!boot_ns)
		return 0;
	if (!json_boot_offset_ns) {
		struct timespec boot, wall;

		if (clock_gettime(CLOCK_BOOTTIME, &boot) == 0 &&
		    clock_gettime(CLOCK_REALTIME, &wall) == 0)
			json_boot_offset_ns =
				((int64_t)wall.tv_sec - (int64_t)boot.tv_sec) * 1000000000LL +
				((int64_t)wall.tv_nsec - (int64_t)boot.tv_nsec);
	}
	return (uint64_t)((int64_t)boot_ns + json_boot_offset_ns);
}

static int grow(char **buf, size_t *len, size_t *cap, size_t more)
{
	size_t want = *len + more + 1;
	char *p;

	if (want <= *cap)
		return 0;
	if (want < *cap * 2)
		want = *cap * 2;
	if (want < 256)
		want = 256;
	p = realloc(*buf, want);
	if (!p)
		return -1;
	*buf = p;
	*cap = want;
	return 0;
}

static int append(char **buf, size_t *len, size_t *cap, const char *s, size_t n)
{
	if (grow(buf, len, cap, n) < 0)
		return -1;
	memcpy(*buf + *len, s, n);
	*len += n;
	(*buf)[*len] = '\0';
	return 0;
}

/* Length of the valid UTF-8 sequence at s (at most n bytes), 0 if invalid:
 * overlong forms, surrogates and code points past U+10FFFF are refused */
static size_t utf8_seq(const unsigned char *s, size_t n)
{
	unsigned int cp;
	size_t len, i;

	if (s[0] < 0x80)
		return 1;
	if ((s[0] & 0xe0) == 0xc0) {
		len = 2; cp = s[0] & 0x1f;
	} else if ((s[0] & 0xf0) == 0xe0) {
		len = 3; cp = s[0] & 0x0f;
	} else if ((s[0] & 0xf8) == 0xf0) {
		len = 4; cp = s[0] & 0x07;
	} else {
		return 0;
	}
	if (len > n)
		return 0;
	for (i = 1; i < len; i++) {
		if ((s[i] & 0xc0) != 0x80)
			return 0;
		cp = (cp << 6) | (s[i] & 0x3f);
	}
	if ((len == 2 && cp < 0x80) || (len == 3 && cp < 0x800) || (len == 4 && cp < 0x10000) ||
	    (cp >= 0xd800 && cp <= 0xdfff) || cp > 0x10ffff)
		return 0;
	return len;
}

int json_escape_append(char **buf, size_t *len, size_t *cap, const char *str, size_t n)
{
	const unsigned char *s = (const unsigned char *)str;
	size_t i = 0, run = 0;
	char esc[8];

	if (append(buf, len, cap, "\"", 1) < 0)
		return -1;
	while (i < n) {
		size_t k = utf8_seq(s + i, n - i);
		const char *rep = NULL;

		if (k == 1) {
			switch (s[i]) {
			case '"':  rep = "\\\""; break;
			case '\\': rep = "\\\\"; break;
			case '\n': rep = "\\n"; break;
			case '\r': rep = "\\r"; break;
			case '\t': rep = "\\t"; break;
			default:
				if (s[i] < 0x20) {
					snprintf(esc, sizeof(esc), "\\u%04x", s[i]);
					rep = esc;
				}
			}
		} else if (k == 0) {
			rep = "\\ufffd";   /* a byte that is not UTF-8 */
			k = 1;
		}
		if (rep) {
			if (run && append(buf, len, cap, (const char *)s + i - run, run) < 0)
				return -1;
			run = 0;
			if (append(buf, len, cap, rep, strlen(rep)) < 0)
				return -1;
		} else {
			run += k;
		}
		i += k;
	}
	if (run && append(buf, len, cap, (const char *)s + i - run, run) < 0)
		return -1;
	return append(buf, len, cap, "\"", 1);
}

static void put(struct json_ev *e, const char *s, size_t n)
{
	if (!e->failed && append(&e->buf, &e->len, &e->cap, s, n) < 0)
		e->failed = 1;
}

/* the separator and the key of a new element */
static void key(struct json_ev *e, const char *k)
{
	if (!e->first)
		put(e, ",", 1);
	e->first = 0;
	if (k) {
		if (!e->failed && json_escape_append(&e->buf, &e->len, &e->cap, k, strlen(k)) < 0)
			e->failed = 1;
		put(e, ":", 1);
	}
}

void json_begin(struct json_ev *e, const char *type, uint64_t ts)
{
	memset(e, 0, sizeof(*e));
	e->type = type;
	e->ts = ts ? ts : json_now_ns();
	/* the envelope comes first, at emit time: what follows are fields */
	e->first = 0;
}

void json_strn(struct json_ev *e, const char *k, const char *s, size_t n)
{
	key(e, k);
	if (!s) {
		put(e, "null", 4);
		return;
	}
	if (!e->failed && json_escape_append(&e->buf, &e->len, &e->cap, s, n) < 0)
		e->failed = 1;
}

void json_str(struct json_ev *e, const char *k, const char *s)
{
	json_strn(e, k, s, s ? strlen(s) : 0);
}

void json_int(struct json_ev *e, const char *k, long long v)
{
	char num[32];

	key(e, k);
	put(e, num, (size_t)snprintf(num, sizeof(num), "%lld", v));
}

void json_uint(struct json_ev *e, const char *k, unsigned long long v)
{
	char num[32];

	key(e, k);
	put(e, num, (size_t)snprintf(num, sizeof(num), "%llu", v));
}

void json_hex(struct json_ev *e, const char *k, unsigned long long v)
{
	char num[32];

	key(e, k);
	put(e, num, (size_t)snprintf(num, sizeof(num), "\"0x%llx\"", v));
}

void json_bool(struct json_ev *e, const char *k, int v)
{
	key(e, k);
	put(e, v ? "true" : "false", v ? 4 : 5);
}

void json_null(struct json_ev *e, const char *k)
{
	key(e, k);
	put(e, "null", 4);
}

void json_b64(struct json_ev *e, const char *k, const void *data, size_t n)
{
	static const char tbl[] =
		"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	const unsigned char *p = data;
	char out[4];
	size_t i;

	key(e, k);
	put(e, "\"", 1);
	for (i = 0; i + 2 < n; i += 3) {
		out[0] = tbl[p[i] >> 2];
		out[1] = tbl[((p[i] & 3) << 4) | (p[i + 1] >> 4)];
		out[2] = tbl[((p[i + 1] & 0xf) << 2) | (p[i + 2] >> 6)];
		out[3] = tbl[p[i + 2] & 0x3f];
		put(e, out, 4);
	}
	if (n - i == 1) {
		out[0] = tbl[p[i] >> 2];
		out[1] = tbl[(p[i] & 3) << 4];
		out[2] = out[3] = '=';
		put(e, out, 4);
	} else if (n - i == 2) {
		out[0] = tbl[p[i] >> 2];
		out[1] = tbl[((p[i] & 3) << 4) | (p[i + 1] >> 4)];
		out[2] = tbl[(p[i + 1] & 0xf) << 2];
		out[3] = '=';
		put(e, out, 4);
	}
	put(e, "\"", 1);
}

void json_obj_begin(struct json_ev *e, const char *k)
{
	key(e, k);
	put(e, "{", 1);
	e->first = 1;
}

void json_obj_end(struct json_ev *e)
{
	put(e, "}", 1);
	e->first = 0;
}

void json_arr_begin(struct json_ev *e, const char *k)
{
	key(e, k);
	put(e, "[", 1);
	e->first = 1;
}

void json_arr_end(struct json_ev *e)
{
	put(e, "]", 1);
	e->first = 0;
}

void json_discard(struct json_ev *e)
{
	free(e->buf);
	e->buf = NULL;
	e->len = e->cap = 0;
}

static void count_type(const char *type)
{
	int i;

	json_total++;
	for (i = 0; i < JSON_TYPES_MAX; i++) {
		if (!json_types[i].type) {
			json_types[i].type = type;
			json_types[i].n = 1;
			return;
		}
		if (strcmp(json_types[i].type, type) == 0) {
			json_types[i].n++;
			return;
		}
	}
}

static int write_all(int fd, const char *p, size_t n)
{
	while (n) {
		ssize_t w = write(fd, p, n);

		if (w < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		p += w;
		n -= (size_t)w;
	}
	return 0;
}

int json_emit(struct json_ev *e)
{
	char head[160];
	char *line = NULL;
	size_t len = 0, cap = 0;
	int n, ret = -1;

	if (json_fd < 0 || e->failed || json_broken) {
		json_discard(e);
		return -1;
	}
	pthread_mutex_lock(&json_lock);
	n = snprintf(head, sizeof(head), "{\"v\":%d,\"seq\":%llu,\"ts\":%llu,\"type\":",
		     JSON_SCHEMA_VERSION, json_seq + 1, (unsigned long long)e->ts);
	if (append(&line, &len, &cap, head, (size_t)n) == 0 &&
	    json_escape_append(&line, &len, &cap, e->type, strlen(e->type)) == 0 &&
	    append(&line, &len, &cap, e->buf ? e->buf : "", e->len) == 0 &&
	    append(&line, &len, &cap, "}\n", 2) == 0) {
		if (write_all(json_fd, line, len) == 0) {
			json_seq++;
			count_type(e->type);
			ret = 0;
		} else if (errno == EPIPE) {
			json_broken = 1;
		}
	}
	pthread_mutex_unlock(&json_lock);
	free(line);
	json_discard(e);
	return ret;
}

unsigned long long json_count_total(void)
{
	return json_total;
}

void json_count_each(void (*fn)(const char *type, unsigned long long n, void *ctx), void *ctx)
{
	int i;

	pthread_mutex_lock(&json_lock);
	for (i = 0; i < JSON_TYPES_MAX && json_types[i].type; i++)
		fn(json_types[i].type, json_types[i].n, ctx);
	pthread_mutex_unlock(&json_lock);
}
