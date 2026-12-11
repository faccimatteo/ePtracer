/*
 * symdiag.c - why does an address not symbolize?
 *
 *   symdiag PID ADDR...
 *
 * Symbolizes the addresses of a process with each combination of the process
 * source options whose meaning changed across blazesym releases, and prints the
 * name or blazesym's reason for each, then the file normalization finds. A
 * diagnosis tool for a device, next to bench/test_symbolize.c: build it
 * statically against the blazesym of the target architecture.
 */
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bpf/blazesym.h"

int main(int argc, char **argv)
{
	struct blaze_symbolizer *sz = blaze_symbolizer_new();
	struct blaze_normalizer_opts nopts = { .type_size = sizeof(nopts) };
	struct blaze_normalizer *nz = blaze_normalizer_new_opts(&nopts);
	uint64_t addrs[256];
	int n = 0, i, v;
	uint32_t pid;

	if (argc < 3) {
		fprintf(stderr, "usage: %s PID ADDR...\n", argv[0]);
		return 2;
	}
	pid = (uint32_t)strtoul(argv[1], NULL, 10);
	for (i = 2; i < argc && n < 256; i++)
		addrs[n++] = strtoull(argv[i], NULL, 0);

	/* KALLSYMS=FILE KADDR=0x...: symbolize a kernel address first, with the
	 * same symbolizer, as the tracer does for every sample */
	if (getenv("KALLSYMS") && getenv("KADDR")) {
		uint64_t ka = strtoull(getenv("KADDR"), NULL, 0);
		struct blaze_symbolize_src_kernel k = {
			.type_size = sizeof(k),
			.kallsyms = getenv("KALLSYMS"),
			.vmlinux = "",
		};
		const struct blaze_syms *kr = blaze_symbolize_kernel_abs_addrs(sz, &k, &ka, 1);

		printf("== kernel first: 0x%llx %s\n", (unsigned long long)ka,
		       kr && kr->cnt && kr->syms[0].name ? kr->syms[0].name :
		       kr && kr->cnt ? blaze_symbolize_reason_str(kr->syms[0].reason) :
		       blaze_err_str(blaze_err_last()));
		blaze_syms_free(kr);
	}

	/* SINGLE=1: each address on its own, to find the one failing a batch */
	if (getenv("SINGLE")) {
		struct blaze_symbolize_src_process src = {
			.type_size = sizeof(src),
			.pid = pid,
			.no_map_files = true,
		};

		printf("== one by one\n");
		for (i = 0; i < n; i++) {
			const struct blaze_syms *r = blaze_symbolize_process_abs_addrs(sz, &src, &addrs[i], 1);

			if (!r)
				printf("   0x%llx call failed: %s\n", (unsigned long long)addrs[i],
				       blaze_err_str(blaze_err_last()));
			else if (r->syms[0].name)
				printf("   0x%llx %s\n", (unsigned long long)addrs[i], r->syms[0].name);
			else
				printf("   0x%llx <no symbol: %s>\n", (unsigned long long)addrs[i],
				       blaze_symbolize_reason_str(r->syms[0].reason));
			blaze_syms_free(r);
		}
		return 0;
	}

	for (v = 0; v < 4; v++) {
		struct blaze_symbolize_src_process src = {
			.type_size = sizeof(src),
			.pid = pid,
			.no_map_files = (v & 1) != 0,
			.debug_syms = (v & 2) != 0,
		};
		const struct blaze_syms *r = blaze_symbolize_process_abs_addrs(sz, &src, addrs, (size_t)n);

		printf("== no_map_files=%d debug_syms=%d\n", src.no_map_files, src.debug_syms);
		if (!r) {
			printf("   failed: %s\n", blaze_err_str(blaze_err_last()));
			continue;
		}
		for (i = 0; i < n && (size_t)i < r->cnt; i++) {
			const struct blaze_sym *s = &r->syms[i];

			if (s->name)
				printf("   0x%llx %s+0x%zx (%s)\n", (unsigned long long)addrs[i], s->name,
				       s->offset, s->module ? s->module : "?");
			else
				printf("   0x%llx <no symbol: %s>\n", (unsigned long long)addrs[i],
				       blaze_symbolize_reason_str(s->reason));
		}
		blaze_syms_free(r);
	}

	if (nz) {
		struct blaze_normalized_user_output *o = blaze_normalize_user_addrs(nz, pid, addrs, (size_t)n);

		printf("== normalized\n");
		for (i = 0; o && (size_t)i < o->output_cnt; i++) {
			const struct blaze_user_meta *m = &o->metas[o->outputs[i].meta_idx];
			const char *what = m->kind == BLAZE_USER_META_KIND_ELF ? m->variant.elf.path :
					   m->kind == BLAZE_USER_META_KIND_APK ? m->variant.apk.path :
					   m->kind == BLAZE_USER_META_KIND_SYM ? "[sym]" :
					   blaze_normalize_reason_str(m->variant.unknown.reason);
			printf("   0x%llx -> %s +0x%llx\n", (unsigned long long)addrs[i], what,
			       (unsigned long long)o->outputs[i].output);
		}
		blaze_user_output_free(o);
	}
	return 0;
}
