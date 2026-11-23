/*
 * test_symbolize.c - symbolize.c against the real blazesym library.
 *
 * Run by bench/run_unit.sh after the blazesym submodule is built. This is the
 * check to run when moving the submodule: a library and a header of different
 * releases, or an option whose zero value changed meaning, show up here as
 * wrong names or missing files, not only on a device.
 *
 * Needs no privilege: it symbolizes its own process and a child of its own.
 */
#include <dlfcn.h>
#include <elf.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#include "symbolize.h"

static int failures;

/* "ok" only for a test that added no failure */
#define OK(before, ...) do { if (failures == (before)) printf(__VA_ARGS__); } while (0)

#define CHECK(cond, ...)                                                    \
	do {                                                                \
		if (!(cond)) {                                              \
			failures++;                                         \
			printf("FAIL %s:%d: ", __FILE__, __LINE__);         \
			printf(__VA_ARGS__);                                \
			printf("\n");                                       \
		}                                                           \
	} while (0)

/* known functions of this binary: noinline, and used, so they stay */
__attribute__((noinline, used)) int ep_marker_alpha(int x) { return x * 3 + 1; }
__attribute__((noinline, used)) int ep_marker_beta(int x) { return x * 5 + 2; }

static const char *name_of(const struct sym_frames *f, size_t i)
{
	return i < f->n && f->sym[i] ? f->sym[i]->name : NULL;
}

/* Own functions, in an order the library must keep: one symbol per address,
 * in the input order. A header and a library of different releases read
 * blaze_sym with the wrong stride, and the second name is garbage. */
static void test_own_process(void)
{
	int failed_before = failures;
	uint64_t addrs[3] = {
		(uint64_t)(uintptr_t)ep_marker_beta + 4,
		(uint64_t)(uintptr_t)ep_marker_alpha + 4,
		(uint64_t)(uintptr_t)ep_marker_beta,
	};
	struct sym_frames f;

	symbolize_stack(addrs, 3, getpid(), &f);
	CHECK(f.n == 3 && !f.fallback, "n %zu fallback %d", f.n, f.fallback);
	CHECK(name_of(&f, 0) && !strcmp(name_of(&f, 0), "ep_marker_beta"), "frame 0: %s", name_of(&f, 0));
	CHECK(name_of(&f, 1) && !strcmp(name_of(&f, 1), "ep_marker_alpha"), "frame 1: %s", name_of(&f, 1));
	CHECK(name_of(&f, 2) && !strcmp(name_of(&f, 2), "ep_marker_beta"), "frame 2: %s", name_of(&f, 2));
	CHECK(f.sym[1] && f.sym[1]->offset == 4, "frame 1 offset %zu, want 4", f.sym[1] ? f.sym[1]->offset : 0);
	CHECK(f.sym[0] && f.sym[0]->module && strstr(f.sym[0]->module, "test_symbolize"),
	      "frame 0 module %s", f.sym[0] ? f.sym[0]->module : NULL);
	symbolize_release(&f);
	OK(failed_before, "ok   own process: names, order, offsets, module\n");
}

/* A frame without a symbol: the entry point of a stripped system binary (in no
 * symbol table) must come back with its file and its offset in the file. */
static void test_stripped_child(void)
{
	int failed_before = failures;
	const char *bin = "/usr/bin/sleep";
	char maps[64], line[512], path[256];
	unsigned long start, end, off, base = 0;
	Elf64_Ehdr eh;
	FILE *f;
	pid_t child;
	int fd, i;

	fd = open(bin, O_RDONLY);
	if (fd < 0 || read(fd, &eh, sizeof(eh)) != sizeof(eh) || eh.e_type != ET_DYN) {
		printf("skip stripped child: %s missing or not PIE\n", bin);
		if (fd >= 0)
			close(fd);
		return;
	}
	close(fd);

	child = fork();
	if (child == 0) {
		execl(bin, "sleep", "5", (char *)NULL);
		_exit(127);
	}
	/* wait for the exec to have replaced the image */
	snprintf(maps, sizeof(maps), "/proc/%d/maps", child);
	for (i = 0; i < 200 && !base; i++) {
		usleep(10000);
		f = fopen(maps, "r");
		if (!f)
			continue;
		while (fgets(line, sizeof(line), f)) {
			path[0] = '\0';
			if (sscanf(line, "%lx-%lx %*s %lx %*s %*s %255s", &start, &end, &off, path) == 4 &&
			    off == 0 && !strcmp(path, bin)) {
				base = start;
				break;
			}
		}
		fclose(f);
	}
	CHECK(base != 0, "the child never mapped %s", bin);
	if (base) {
		uint64_t addr = base + eh.e_entry;
		struct sym_frames f;

		symbolize_stack(&addr, 1, child, &f);
		if (name_of(&f, 0)) {
			printf("skip stripped child: the entry point has a symbol (%s)\n", name_of(&f, 0));
		} else {
			CHECK(f.mod[0].path && !strcmp(f.mod[0].path, bin), "module %s, want %s",
			      f.mod[0].path, bin);
			CHECK(f.mod[0].off == eh.e_entry, "module offset 0x%llx, want 0x%llx",
			      (unsigned long long)f.mod[0].off, (unsigned long long)eh.e_entry);
			OK(failed_before, "ok   frame without a symbol: %s+0x%llx\n", symbolize_basename(f.mod[0].path),
			       (unsigned long long)f.mod[0].off);
		}
		symbolize_release(&f);
	}
	kill(child, SIGKILL);
	waitpid(child, NULL, 0);
}

/* Code in anonymous memory (a JIT, an unpacked payload) is in no file */
static void test_anonymous(void)
{
	int failed_before = failures;
	void *p = mmap(NULL, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	uint64_t addr = (uint64_t)(uintptr_t)p + 16;
	struct sym_frames f;

	CHECK(p != MAP_FAILED, "mmap");
	symbolize_stack(&addr, 1, getpid(), &f);
	CHECK(!name_of(&f, 0), "anonymous memory got a name: %s", name_of(&f, 0));
	CHECK(!f.mod[0].path, "anonymous memory got a file: %s", f.mod[0].path);
	symbolize_release(&f);
	munmap(p, 4096);
	OK(failed_before, "ok   anonymous memory: no symbol, no file\n");
}

/* MDI_LIB: a library with its symbols only in .gnu_debugdata, as Android
 * system libraries. Without blazesym's xz support no name comes back (and
 * blazesym 0.2 fails the whole request on it). */
static void test_minidebuginfo(void)
{
	int failed_before = failures;
	const char *path = getenv("MDI_LIB");
	void *(*where)(void);
	struct sym_frames f;
	uint64_t addr;
	void *h;

	if (!path) {
		printf("skip MiniDebugInfo: MDI_LIB not set\n");
		return;
	}
	h = dlopen(path, RTLD_NOW);
	CHECK(h != NULL, "dlopen %s: %s", path, dlerror());
	if (!h)
		return;
	where = (void *(*)(void))dlsym(h, "mdi_addr");
	addr = (uint64_t)(uintptr_t)where() + 4;
	symbolize_stack(&addr, 1, getpid(), &f);
	CHECK(name_of(&f, 0) && !strcmp(name_of(&f, 0), "mdi_hidden"),
	      "MiniDebugInfo symbol: %s (blazesym built without xz?)", name_of(&f, 0));
	symbolize_release(&f);
	OK(failed_before, "ok   MiniDebugInfo (.gnu_debugdata, xz): mdi_hidden\n");
}

/* BAD_LIB: a library whose .gnu_debugdata is corrupt. Unpatched blazesym
 * fails any request with an address in it (symbolize_stack then falls back
 * to one frame at a time); patched, it skips the section. Either way the
 * other frames of the stack must keep their names. */
static void test_fallback(void)
{
	int failed_before = failures;
	const char *path = getenv("BAD_LIB");
	void *(*where)(void);
	struct sym_frames f;
	uint64_t addrs[3];
	void *h;

	if (!path) {
		printf("skip fallback: BAD_LIB not set\n");
		return;
	}
	h = dlopen(path, RTLD_NOW);
	CHECK(h != NULL, "dlopen %s: %s", path, dlerror());
	if (!h)
		return;
	where = (void *(*)(void))dlsym(h, "mdi_addr");
	addrs[0] = (uint64_t)(uintptr_t)ep_marker_alpha + 4;
	addrs[1] = (uint64_t)(uintptr_t)where() + 4;
	addrs[2] = (uint64_t)(uintptr_t)ep_marker_beta + 4;
	symbolize_stack(addrs, 3, getpid(), &f);
	CHECK(name_of(&f, 0) && !strcmp(name_of(&f, 0), "ep_marker_alpha"), "frame 0: %s", name_of(&f, 0));
	CHECK(!name_of(&f, 1), "frame 1 named: %s", name_of(&f, 1));
	CHECK(f.mod[1].path && strstr(f.mod[1].path, "libbad"), "frame 1 file: %s", f.mod[1].path);
	CHECK(name_of(&f, 2) && !strcmp(name_of(&f, 2), "ep_marker_beta"), "frame 2: %s", name_of(&f, 2));
	symbolize_release(&f);
	OK(failed_before, "ok   a corrupt .gnu_debugdata: the other frames keep their names (%s)\n",
	   f.fallback ? "frame-by-frame fallback" : "section skipped by blazesym");
}

int main(void)
{
	if (symbolize_init() < 0) {
		printf("FAIL no symbolizer\n");
		return 1;
	}
	test_own_process();
	test_stripped_child();
	test_anonymous();
	test_minidebuginfo();
	test_fallback();
	symbolize_fini();
	if (failures) {
		printf("%d failure(s)\n", failures);
		return 1;
	}
	printf("all passed\n");
	return 0;
}
