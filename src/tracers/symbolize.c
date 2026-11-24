/*
 * symbolize.c - addresses to symbols, and to files for those without one.
 *
 * A thin layer over blazesym's C API, kept apart from the stack tracer so it
 * builds on its own: bench/test_symbolize.c checks it against the real library,
 * which is how a blazesym update is validated.
 */
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

#include "symbolize.h"

static struct blaze_symbolizer *symbolizer = NULL;
/* for the frames without a symbol: which file they are in, and where */
static struct blaze_normalizer *normalizer = NULL;
/* a readable copy of /proc/kallsyms, when the kernel hides its addresses */
static char kallsyms_copy[256];

/* 1 when /proc/kallsyms shows real addresses to this process */
static int kallsyms_visible(void)
{
	char line[256];
	unsigned long long addr;
	int seen = 0, nonzero = 0;
	FILE *f = fopen("/proc/kallsyms", "r");

	if (!f)
		return 0;
	while (seen < 64 && fgets(line, sizeof(line), f)) {
		if (sscanf(line, "%llx", &addr) == 1) {
			seen++;
			if (addr)
				nonzero++;
		}
	}
	fclose(f);
	return nonzero > 0;
}

static int write_sysctl(const char *path, const char *val)
{
	int fd = open(path, O_WRONLY | O_CLOEXEC);
	ssize_t n;

	if (fd < 0)
		return -1;
	n = write(fd, val, strlen(val));
	close(fd);
	return n == (ssize_t)strlen(val) ? 0 : -1;
}

/*
 * symbolize_kallsyms_snapshot
 *
 * Description:
 * With kernel.kptr_restrict at 2, the Android default, /proc/kallsyms shows
 * every address as 0 even to root, and no kernel frame can be named. As root
 * ePtracer lowers it to 1 just for the time it takes to copy the file, then
 * puts the original value back: the copy stays valid for the whole boot (KASLR
 * included) and is what blazesym reads. Nothing is done when the addresses are
 * visible already (most distributions, as root).
 *
 * Return:
 * 1 when a copy is in use, 0 when not needed, -1 when it could not be made
 * (kernel frames then stay unnamed).
 */
/* whatever path the process leaves by (a return from main included), the
 * copy goes; only a SIGKILL leaves it behind */
static void kallsyms_copy_unlink(void)
{
	if (kallsyms_copy[0]) {
		unlink(kallsyms_copy);
		kallsyms_copy[0] = '\0';
	}
}

int symbolize_kallsyms_snapshot(void)
{
	static int registered;
	const char *knob = "/proc/sys/kernel/kptr_restrict";
	const char *dir = getenv("TMPDIR");
	char saved[16] = {0}, buf[65536];
	int in = -1, out = -1, ret = -1;
	FILE *f;
	ssize_t n;

	if (kallsyms_visible())
		return 0;
	if (geteuid() != 0)
		return -1;
	f = fopen(knob, "r");
	if (!f || !fgets(saved, sizeof(saved), f)) {
		if (f)
			fclose(f);
		return -1;
	}
	fclose(f);
	if (!dir || access(dir, W_OK) != 0)
		dir = access("/data/local/tmp", W_OK) == 0 ? "/data/local/tmp" : "/tmp";
	snprintf(kallsyms_copy, sizeof(kallsyms_copy), "%s/eptracer-kallsyms.XXXXXX", dir);
	out = mkstemp(kallsyms_copy);
	if (out < 0) {
		kallsyms_copy[0] = '\0';
		return -1;
	}
	if (!registered && atexit(kallsyms_copy_unlink) == 0)
		registered = 1;
	if (write_sysctl(knob, "1") < 0)
		goto done;
	in = open("/proc/kallsyms", O_RDONLY | O_CLOEXEC);
	if (in >= 0) {
		ret = 1;
		while ((n = read(in, buf, sizeof(buf))) > 0)
			if (write(out, buf, (size_t)n) != n) {
				ret = -1;
				break;
			}
		if (n < 0)
			ret = -1;
		close(in);
	}
	/* back to the original value at once, whatever happened */
	write_sysctl(knob, saved);
done:
	close(out);
	if (ret < 0) {
		unlink(kallsyms_copy);
		kallsyms_copy[0] = '\0';
	}
	return ret;
}

int symbolize_init(void)
{
	/* VMAs and build IDs are not cached: a target maps new libraries as it
	 * runs, and the build IDs are not shown */
	struct blaze_normalizer_opts nopts = {
		.type_size = sizeof(nopts),
		.cache_vmas = false,
		.build_ids = false,
	};

	if (!symbolizer)
		symbolizer = blaze_symbolizer_new();
	if (!symbolizer)
		return -1;
	/* optional: without it frames without a symbol just show no file */
	if (!normalizer)
		normalizer = blaze_normalizer_new_opts(&nopts);
	return 0;
}

void symbolize_fini(void)
{
	kallsyms_copy_unlink();
	blaze_normalizer_free(normalizer);
	normalizer = NULL;
	blaze_symbolizer_free(symbolizer);
	symbolizer = NULL;
}

/*
 * symbolize_batch
 *
 * Description:
 * One blazesym request for the frames of a stack, user (pid > 0) or kernel
 * (pid 0). Every option whose zero value changed meaning across blazesym
 * releases is set explicitly, so that moving the submodule cannot silently
 * change what is read:
 *
 * - no_map_files: the binaries are opened by the paths in /proc/PID/maps (the
 *   default of blazesym-c 0.1.0-rc.1, whose `map_files` member was inverted in
 *   0.1.0), which works without CAP_SYS_ADMIN and across mount namespaces.
 * - vmlinux "": kallsyms only. A vmlinux found on disk may belong to another
 *   kernel build, and kallsyms is always the running kernel's.
 *
 * Return:
 * One symbol per address (blaze_syms_free), or NULL when the request failed.
 */
static const struct blaze_syms *symbolize_batch(const uint64_t *addrs, size_t n, pid_t pid)
{
	if (pid) {
		struct blaze_symbolize_src_process src = {
			.type_size = sizeof(src),
			.pid = (uint32_t)pid,
			.debug_syms = false,
			.perf_map = false,
			.no_map_files = true,
		};
		return blaze_symbolize_process_abs_addrs(symbolizer, &src, addrs, n);
	}
	struct blaze_symbolize_src_kernel src = {
		.type_size = sizeof(src),
		/* NULL: the running kernel's /proc/kallsyms */
		.kallsyms = kallsyms_copy[0] ? kallsyms_copy : NULL,
		.vmlinux = "",
		.debug_syms = false,
	};
	return blaze_symbolize_kernel_abs_addrs(symbolizer, &src, addrs, n);
}

static void keep(struct sym_frames *f, const struct blaze_syms *r)
{
	if (r)
		f->res[f->nres++] = r;
}

/*
 * symbolize_modules
 *
 * Description:
 * For the user frames without a symbol, finds the file each one is in and its
 * offset in that file: in a stripped library, "libart.so+0x3a1f0" is what can
 * be looked up with a disassembler, and it is what groups frames by library.
 * Only those frames are normalized.
 */
static void symbolize_modules(const uint64_t *stack, pid_t pid, struct sym_frames *f)
{
	uint64_t addrs[SYMBOLIZE_MAX_FRAMES];
	size_t idx[SYMBOLIZE_MAX_FRAMES];
	struct blaze_normalized_user_output *out;
	size_t i, cnt = 0;

	if (!pid || !normalizer)
		return;
	for (i = 0; i < f->n; i++) {
		if (f->sym[i])
			continue;
		addrs[cnt] = stack[i];
		idx[cnt++] = i;
	}
	if (!cnt)
		return;
	out = blaze_normalize_user_addrs(normalizer, (uint32_t)pid, addrs, cnt);
	if (!out)
		return;
	f->norm = out;
	for (i = 0; i < cnt && i < out->output_cnt; i++) {
		const struct blaze_normalized_output *o = &out->outputs[i];
		const struct blaze_user_meta *m;

		if (o->meta_idx >= out->meta_cnt)
			continue;
		m = &out->metas[o->meta_idx];
		switch (m->kind) {
		case BLAZE_USER_META_KIND_ELF:
			f->mod[idx[i]].path = m->variant.elf.path;
			break;
		case BLAZE_USER_META_KIND_APK:
			f->mod[idx[i]].path = m->variant.apk.path;
			break;
		case BLAZE_USER_META_KIND_SYM:
			f->mod[idx[i]].path = "[vdso]";
			break;
		default:
			continue;
		}
		f->mod[idx[i]].off = o->output;
	}
}

/*
 * symbolize_stack
 *
 * Description:
 * The symbol of every frame, and for user frames without one, the file and
 * offset. One request for the whole stack is the fast path; blazesym fails a
 * request as a whole when one file defeats it (a format it does not support),
 * and then the frames are taken one at a time, so that the others keep their
 * names.
 */
void symbolize_stack(const uint64_t *stack, size_t n, pid_t pid, struct sym_frames *f)
{
	const struct blaze_syms *r;
	size_t i;

	memset(f, 0, sizeof(*f));
	if (n > SYMBOLIZE_MAX_FRAMES)
		n = SYMBOLIZE_MAX_FRAMES;
	f->n = n;
	if (!symbolizer || !n)
		return;

	r = symbolize_batch(stack, n, pid);
	if (r) {
		keep(f, r);
		for (i = 0; i < n && i < r->cnt; i++)
			if (r->syms[i].name)
				f->sym[i] = &r->syms[i];
	} else if (n > 1) {
		f->fallback = 1;
		for (i = 0; i < n; i++) {
			r = symbolize_batch(&stack[i], 1, pid);
			if (r && r->cnt == 1 && r->syms[0].name) {
				keep(f, r);
				f->sym[i] = &r->syms[0];
			} else {
				blaze_syms_free(r);
			}
		}
	}
	symbolize_modules(stack, pid, f);
}

void symbolize_release(struct sym_frames *f)
{
	size_t i;

	for (i = 0; i < f->nres; i++)
		blaze_syms_free(f->res[i]);
	f->nres = 0;
	blaze_user_output_free(f->norm);
	f->norm = NULL;
}

/*
 * symbolize_file_offset
 *
 * Description:
 * The file a user address is in, and its offset in that file, whether the
 * address has a symbol or not: what a --stack-at probe is identified by.
 *
 * Return:
 * 0, or -1 when the address is in no file.
 */
int symbolize_file_offset(pid_t pid, uint64_t addr, char *path, size_t len, uint64_t *off)
{
	struct blaze_normalized_user_output *out;
	int ret = -1;

	if (!normalizer || !pid)
		return -1;
	out = blaze_normalize_user_addrs(normalizer, (uint32_t)pid, &addr, 1);
	if (!out)
		return -1;
	if (out->output_cnt == 1 && out->outputs[0].meta_idx < out->meta_cnt) {
		const struct blaze_user_meta *m = &out->metas[out->outputs[0].meta_idx];
		const char *p = m->kind == BLAZE_USER_META_KIND_ELF ? m->variant.elf.path :
				m->kind == BLAZE_USER_META_KIND_APK ? m->variant.apk.path : NULL;

		if (p) {
			snprintf(path, len, "%s", p);
			*off = out->outputs[0].output;
			ret = 0;
		}
	}
	blaze_user_output_free(out);
	return ret;
}

/* the last path component, for the text output */
const char *symbolize_basename(const char *path)
{
	const char *slash = path ? strrchr(path, '/') : NULL;

	return slash ? slash + 1 : path;
}

