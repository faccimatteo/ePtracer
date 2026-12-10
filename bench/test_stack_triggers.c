/*
 * test_stack_triggers.c - parsing of --stack-on and --stack-at.
 *
 * stack_triggers.c is built into eptracer.c; here it is included with stubs
 * for the logging and libbpf calls it makes, so that only the parsing runs.
 */
#include <linux/types.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "stack_tracing.h"

#define log_error(...) ((void)0)
#define log_info(...) ((void)0)
struct bpf_link;
struct bpf_program;
struct bpf_map;
struct eptracer_bpf {
	struct { struct bpf_program *stack_at_probe; } progs;
	struct { struct bpf_map *stack_on_map, *stack_cfg_map; } maps;
};
#define BPF_ANY 0
static struct bpf_link *bpf_program__attach_uprobe(const struct bpf_program *p, bool r, int pid,
						   const char *path, size_t off)
{ (void)p; (void)r; (void)pid; (void)path; (void)off; return NULL; }
static int bpf_program__set_autoattach(struct bpf_program *p, bool on) { (void)p; (void)on; return 0; }
static void bpf_link__destroy(struct bpf_link *l) { (void)l; }
static int bpf_map__fd(const struct bpf_map *m) { (void)m; return -1; }
static int bpf_map_update_elem(int fd, const void *k, const void *v, unsigned long long f)
{ (void)fd; (void)k; (void)v; (void)f; return 0; }

#include "../src/tracers/stack_triggers.c"

static int failures;
#define CHECK(cond, ...) do { if (!(cond)) { failures++; printf("FAIL %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

int main(void)
{
	unsigned char nrs[STACK_ON_MAX_NR];
	int f;

	memset(nrs, 0, sizeof(nrs));
	f = stack_on_parse("openat, mprotect,signals", nrs);
	CHECK(f == (STACK_ON_SYSCALLS | STACK_ON_SIGNALS), "flags %d", f);
	CHECK(nrs[__NR_openat] && nrs[__NR_mprotect], "openat/mprotect not set");
	CHECK(!nrs[__NR_read], "read set");
	CHECK(!strcmp(stack_syscall_name(__NR_ptrace), "ptrace"), "name of ptrace");

	memset(nrs, 0, sizeof(nrs));
	CHECK(stack_on_parse("signals", nrs) == STACK_ON_SIGNALS, "signals alone");
	CHECK(stack_on_parse("63", nrs) == STACK_ON_SYSCALLS && nrs[63], "a number");
	CHECK(stack_on_parse("openat,http", nrs) == (STACK_ON_SYSCALLS | STACK_ON_HTTP), "http");
	CHECK(stack_on_parse("HTTP", nrs) == STACK_ON_HTTP, "http alone, any case");
	CHECK(stack_on_parse("opnat", nrs) < 0, "a typo accepted");
	CHECK(stack_on_parse("100000", nrs) < 0, "out of range accepted");
	CHECK(stack_on_parse("", nrs) == 0, "empty");

	CHECK(stack_at_parse("/bin/sh+0x10") == 1 && stack_probes[0].off == 0x10 &&
	      !strcmp(stack_probes[0].path, "/bin/sh"), "a probe");
	CHECK(stack_at_parse("/bin/sh+0x10,/bin/sh+32") == 2 && stack_probes[1].off == 32, "two probes");
	CHECK(stack_at_which("/bin/sh", 32) == 1 && stack_at_which("/bin/sh", 33) == -1, "which");
	CHECK(stack_at_parse("sh+0x10") < 0, "a relative path accepted");
	CHECK(stack_at_parse("/bin/sh+zz") < 0, "a bad offset accepted");
	CHECK(stack_at_parse("/nonexistent/x+0x1") < 0, "a missing file accepted");
	CHECK(stack_at_parse("/bin/sh") < 0, "no offset accepted");

	if (failures) {
		printf("%d failure(s)\n", failures);
		return 1;
	}
	printf("all passed\n");
	return 0;
}
