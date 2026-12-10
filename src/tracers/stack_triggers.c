/*
 * stack_triggers.c - stacks taken on an event of the target, not by sampling.
 *
 * Sampling (-s) answers "where does the process spend its time". Debugging a
 * black box usually asks "which code did this": which function opened that
 * file, made that memory executable, raised that SIGSEGV, called that
 * stripped function. These are the stacks of --stack-on and --stack-at, taken
 * in the BPF program at the event itself:
 *
 *   --stack-on openat,mprotect,ptrace,signals   system calls by name, "signals"
 *                                               for the fault signals, "http"
 *                                               for each request (with -H)
 *   --stack-at /system/lib64/libfoo.so+0x1234   a uprobe on a file offset, as
 *                                               printed for frames without a
 *                                               symbol
 */
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <asm/unistd.h>

#define STACK_AT_MAX 16

struct stack_probe {
	char path[PATH_MAX];
	unsigned long long off;
	struct bpf_link *link;
};

static struct stack_probe stack_probes[STACK_AT_MAX];
static int stack_probe_cnt;
/* --stack-on: STACK_ON_* flags, and the system calls asked for */
static int stack_on_flags;
static unsigned char stack_on_nrs[STACK_ON_MAX_NR];

/* Hands the parsed --stack-on to the BPF programs, once loaded */
static int stack_on_apply(struct eptracer_bpf *s)
{
	__u32 key = 0, cfg = (__u32)stack_on_flags;
	int fd = bpf_map__fd(s->maps.stack_on_map);

	bpf_program__set_autoattach(s->progs.stack_at_probe, false);
	for (__u32 nr = 0; nr < STACK_ON_MAX_NR; nr++) {
		__u8 on = 1;

		if (stack_on_nrs[nr] && bpf_map_update_elem(fd, &nr, &on, BPF_ANY) < 0)
			return -1;
	}
	return bpf_map_update_elem(bpf_map__fd(s->maps.stack_cfg_map), &key, &cfg, BPF_ANY);
}

#define SC(n) { #n, __NR_##n }
/* The system calls --stack-on knows by name: the ones worth a stack in a
 * black box (files, memory, processes, sockets, anti-debugging). A number
 * works for any other. */
static const struct { const char *name; int nr; } stack_syscalls[] = {
#ifdef __NR_open
	SC(open),
#endif
#ifdef __NR_stat
	SC(stat),
#endif
#ifdef __NR_access
	SC(access),
#endif
#ifdef __NR_fork
	SC(fork),
#endif
#ifdef __NR_vfork
	SC(vfork),
#endif
#ifdef __NR_unlink
	SC(unlink),
#endif
#ifdef __NR_readlink
	SC(readlink),
#endif
	SC(openat), SC(close), SC(read), SC(write), SC(pread64), SC(pwrite64),
	SC(readlinkat), SC(faccessat), SC(newfstatat), SC(statx), SC(unlinkat),
	SC(renameat2), SC(mkdirat), SC(fchmodat), SC(fchownat), SC(ioctl),
	SC(mmap), SC(mprotect), SC(munmap), SC(madvise), SC(memfd_create),
	SC(execve), SC(execveat), SC(clone), SC(clone3), SC(exit), SC(exit_group),
	SC(kill), SC(tkill), SC(tgkill), SC(rt_sigaction), SC(rt_sigreturn),
	SC(ptrace), SC(prctl), SC(seccomp), SC(setuid), SC(setgid), SC(setresuid),
	SC(capset), SC(keyctl), SC(add_key), SC(mount), SC(umount2), SC(chroot),
	SC(socket), SC(connect), SC(bind), SC(listen), SC(accept4), SC(sendto),
	SC(recvfrom), SC(sendmsg), SC(recvmsg), SC(getsockopt), SC(setsockopt),
	SC(process_vm_readv), SC(process_vm_writev), SC(perf_event_open), SC(bpf),
	SC(init_module), SC(finit_module), SC(getdents64), SC(inotify_add_watch),
	SC(futex), SC(nanosleep), SC(clock_gettime), SC(getrandom), SC(sched_yield),
	SC(uname), SC(sysinfo), SC(getpid), SC(gettid),
};
#undef SC

/* The name of a system call number, NULL when not in the table */
static const char *stack_syscall_name(unsigned nr)
{
	for (size_t i = 0; i < sizeof(stack_syscalls) / sizeof(*stack_syscalls); i++)
		if ((unsigned)stack_syscalls[i].nr == nr)
			return stack_syscalls[i].name;
	return NULL;
}

static const char *stack_signal_name(int sig)
{
	switch (sig) {
	case 4: return "SIGILL";
	case 5: return "SIGTRAP";
	case 6: return "SIGABRT";
	case 7: return "SIGBUS";
	case 8: return "SIGFPE";
	case 11: return "SIGSEGV";
	case 31: return "SIGSYS";
	}
	return NULL;
}

/*
 * stack_on_parse
 *
 * Description:
 * --stack-on: comma separated system call names or numbers, "signals", and
 * "http" for the requests -H captures.
 * Sets one byte per system call in `nrs` (STACK_ON_MAX_NR of them).
 *
 * Return:
 * the STACK_ON_* flags, or -1 (logged) on a name not known.
 */
static int stack_on_parse(const char *spec, unsigned char *nrs)
{
	char *copy, *tok, *save = NULL;
	int flags = 0;

	if (!spec || !*spec)
		return 0;
	copy = strdup(spec);
	if (!copy)
		return -1;
	for (tok = strtok_r(copy, ", ", &save); tok; tok = strtok_r(NULL, ", ", &save)) {
		char *end;
		long nr = -1;

		if (!strcasecmp(tok, "signals") || !strcasecmp(tok, "signal")) {
			flags |= STACK_ON_SIGNALS;
			continue;
		}
		if (!strcasecmp(tok, "http")) {
			flags |= STACK_ON_HTTP;
			continue;
		}
		if (tok[0] >= '0' && tok[0] <= '9') {
			nr = strtol(tok, &end, 10);
			if (*end)
				nr = -1;
		} else {
			for (size_t i = 0; i < sizeof(stack_syscalls) / sizeof(*stack_syscalls); i++)
				if (!strcmp(stack_syscalls[i].name, tok))
					nr = stack_syscalls[i].nr;
		}
		if (nr < 0 || nr >= STACK_ON_MAX_NR) {
			log_error("[!] --stack-on: '%s' is not a system call this build knows "
				  "(a name like openat, a number, 'signals' or 'http')", tok);
			free(copy);
			return -1;
		}
		nrs[nr] = 1;
		flags |= STACK_ON_SYSCALLS;
	}
	free(copy);
	return flags;
}

/*
 * stack_at_parse
 *
 * Description:
 * --stack-at: comma separated FILE+OFFSET, the offset in the file (hex with
 * 0x, else decimal), as the stack tracer prints frames without a symbol. The
 * file must be given by its full path, as /proc/PID/maps shows it; an APK
 * works too, at the offset of the code inside it.
 *
 * Return:
 * the number of probes, -1 (logged) on a malformed one.
 */
static int stack_at_parse(const char *spec)
{
	char *copy, *tok, *save = NULL;

	stack_probe_cnt = 0;
	if (!spec || !*spec)
		return 0;
	copy = strdup(spec);
	if (!copy)
		return -1;
	for (tok = strtok_r(copy, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
		char *plus = strrchr(tok, '+'), *end;
		struct stack_probe *p;
		struct stat st;

		if (stack_probe_cnt == STACK_AT_MAX) {
			log_error("[!] --stack-at: at most %d probes", STACK_AT_MAX);
			goto fail;
		}
		p = &stack_probes[stack_probe_cnt];
		if (!plus || plus == tok) {
			log_error("[!] --stack-at '%s': FILE+OFFSET expected, e.g. "
				  "/system/lib64/libc.so+0x4f2a0", tok);
			goto fail;
		}
		*plus = '\0';
		errno = 0;
		p->off = strtoull(plus + 1, &end, 0);
		if (errno || *end || end == plus + 1) {
			log_error("[!] --stack-at: '%s' is not an offset", plus + 1);
			goto fail;
		}
		if (tok[0] != '/' || stat(tok, &st) < 0 || !S_ISREG(st.st_mode)) {
			log_error("[!] --stack-at: '%s' is not a file; give its full path, "
				  "as in /proc/PID/maps", tok);
			goto fail;
		}
		snprintf(p->path, sizeof(p->path), "%s", tok);
		stack_probe_cnt++;
	}
	free(copy);
	return stack_probe_cnt;
fail:
	free(copy);
	stack_probe_cnt = 0;
	return -1;
}

/* Attaches the parsed --stack-at probes, for every process (the BPF program
 * keeps the target's hits) */
static int stack_at_attach(struct eptracer_bpf *s)
{
	for (int i = 0; i < stack_probe_cnt; i++) {
		struct stack_probe *p = &stack_probes[i];

		p->link = bpf_program__attach_uprobe(s->progs.stack_at_probe, false, -1,
						     p->path, (size_t)p->off);
		if (!p->link) {
			log_error("[!] --stack-at: cannot place a probe at %s+0x%llx: %s",
				  p->path, p->off, strerror(errno));
			return -1;
		}
		log_info("[+] Stack at each call of %s+0x%llx", p->path, p->off);
	}
	return 0;
}

static void stack_at_detach(void)
{
	for (int i = 0; i < stack_probe_cnt; i++) {
		bpf_link__destroy(stack_probes[i].link);
		stack_probes[i].link = NULL;
	}
}

/* The --stack-at probe a hit belongs to, by the file and offset of its first
 * frame; -1 when not found (a single probe is then the one) */
static int stack_at_which(const char *path, unsigned long long off)
{
	if (stack_probe_cnt == 1)
		return 0;
	for (int i = 0; path && i < stack_probe_cnt; i++)
		if (stack_probes[i].off == off && !strcmp(stack_probes[i].path, path))
			return i;
	return -1;
}
