#ifndef EPTRACER_SYMBOLIZE_H
#define EPTRACER_SYMBOLIZE_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include "bpf/blazesym.h"

/* frames looked at per stack, at least MAX_STACK_RAWTP */
#define SYMBOLIZE_MAX_FRAMES 128

/* The file of a frame and its offset there, for frames without a symbol */
struct sym_module {
	const char *path;   /* NULL: not in a file (anonymous memory, JIT code) */
	uint64_t off;
};

/* 0, or -1 when no symbolizer could be made */
int symbolize_init(void);
void symbolize_fini(void);

/* kptr_restrict=2 (Android): a copy of /proc/kallsyms with real addresses,
 * taken as root with the knob lowered for an instant. 1 in use, 0 not
 * needed, -1 failed */
int symbolize_kallsyms_snapshot(void);

/* The frames of one stack, symbolized */
struct sym_frames {
	size_t n;
	/* per frame: its symbol, NULL when it has none */
	const struct blaze_sym *sym[SYMBOLIZE_MAX_FRAMES];
	/* per frame without a symbol (user stacks): its file, when known */
	struct sym_module mod[SYMBOLIZE_MAX_FRAMES];
	/* 1 when blazesym failed the stack as a whole and the frames were
	 * symbolized one by one */
	int fallback;
	/* owned by the frames, freed by symbolize_release */
	const struct blaze_syms *res[SYMBOLIZE_MAX_FRAMES];
	size_t nres;
	struct blaze_normalized_user_output *norm;
};

/* The frames of a process's stack (pid > 0) or of the kernel's (pid 0) */
void symbolize_stack(const uint64_t *stack, size_t n, pid_t pid, struct sym_frames *f);
void symbolize_release(struct sym_frames *f);

int symbolize_file_offset(pid_t pid, uint64_t addr, char *path, size_t len, uint64_t *off);
const char *symbolize_basename(const char *path);

#endif
