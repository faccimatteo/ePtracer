#ifndef __JSON_OUT_H
#define __JSON_OUT_H

/*
 * Machine interface (--json): one event per line (NDJSON) on the original
 * stdout, and nothing else there. See docs/design/machine-interface.md.
 *
 * An event is built field by field, then emitted whole: emitting takes the
 * lock, numbers the event (seq follows the output order) and writes the line
 * in one go, so threads never interleave.
 *
 *   struct json_ev e;
 *   json_begin(&e, "syscall", 0);
 *   json_int(&e, "pid", pid);
 *   json_obj_begin(&e, "args");
 *   json_str(&e, "filename", name);
 *   json_obj_end(&e);
 *   json_emit(&e);
 */

#include <stddef.h>
#include <stdint.h>

#define JSON_SCHEMA_VERSION 1

struct json_ev {
	char       *buf;
	size_t      len;
	size_t      cap;
	int         first;   /* no element yet at the current nesting level */
	int         failed;  /* out of memory: the event is dropped */
	const char *type;
	uint64_t    ts;      /* wall clock, ns since the epoch */
};

/* Takes over stdout for the event stream: the stream gets a private copy of
 * fd 1, and fd 1 itself is pointed at stderr, so any other print (a tracer
 * still printing text, libbpf, a spawned child) can no longer reach it.
 * Returns 0, or -1 when stdout could not be duplicated. */
int json_out_start(void);
int json_out_enabled(void);
/* The reader of the stream went away (a write failed with EPIPE) */
int json_out_broken(void);

/* Wall clock now, in ns since the epoch */
uint64_t json_now_ns(void);
/* A kernel timestamp (bpf_ktime_get_boot_ns, CLOCK_BOOTTIME) as wall clock.
 * CLOCK_BOOTTIME keeps counting through suspend, so the offset to the wall
 * clock stays put on a phone that sleeps. 0 stays 0 (now, for json_begin). */
uint64_t json_boot_to_wall(uint64_t boot_ns);

/* ts 0: now */
void json_begin(struct json_ev *e, const char *type, uint64_t ts);
void json_str(struct json_ev *e, const char *key, const char *s);
void json_strn(struct json_ev *e, const char *key, const char *s, size_t n);
void json_int(struct json_ev *e, const char *key, long long v);
void json_uint(struct json_ev *e, const char *key, unsigned long long v);
void json_hex(struct json_ev *e, const char *key, unsigned long long v);   /* "0x..." */
void json_bool(struct json_ev *e, const char *key, int v);
void json_null(struct json_ev *e, const char *key);
void json_b64(struct json_ev *e, const char *key, const void *data, size_t n);
/* key NULL inside an array */
void json_obj_begin(struct json_ev *e, const char *key);
void json_obj_end(struct json_ev *e);
void json_arr_begin(struct json_ev *e, const char *key);
void json_arr_end(struct json_ev *e);
/* Writes the event and frees it. Returns 0, or -1 when it was dropped. */
int json_emit(struct json_ev *e);
/* Frees an event without writing it */
void json_discard(struct json_ev *e);

/* --json-body-max: HTTP bodies are cut at this many bytes (default 1 MiB) */
#define JSON_BODY_MAX_DEFAULT (1024 * 1024)
void json_set_body_max(size_t n);
size_t json_body_max(void);

/* Events emitted so far, all types / one type */
unsigned long long json_count_total(void);
/* Calls fn for every type emitted so far, with its count */
void json_count_each(void (*fn)(const char *type, unsigned long long n, void *ctx), void *ctx);

/* Serialization only, for the tests: appends s as a JSON string literal */
int json_escape_append(char **buf, size_t *len, size_t *cap, const char *s, size_t n);

#endif /* __JSON_OUT_H */
