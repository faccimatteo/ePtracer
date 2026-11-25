/*
 * proc_events.c
 *
 * --json only: the lifecycle of the traced processes, for a process list.
 *
 *   process.start  a process became a target: forked by a target, switched to
 *                  the target uid (an Android app leaving zygote), started by -p,
 *                  or already running when tracing began ("via":"existing")
 *   process.exec   a target ran a new program
 *   process.exit   the last thread of a target is gone
 *
 * The kernel side (follow_fork, follow_exit, proc_exec, proc_setresuid,
 * proc_setuid in eptracer.bpf.c) only reports; this side keeps the set of the
 * processes announced, so that each one starts once and exits once.
 */
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PROC_SET_SIZE 8192   /* power of two, above MAX_TRACED_PROCESSES */

static struct ring_buffer *proc_rbuf;
static pthread_t proc_thread;
static int proc_thread_started;
static struct bpf_link *uid_raw_link; /* see proc_uid_raw */
/* the processes announced with process.start: open addressing, 0 is free,
 * PROC_TOMB a deleted slot */
#define PROC_TOMB 0xffffffffu
static __u32 proc_set[PROC_SET_SIZE];
static pthread_mutex_t proc_lock = PTHREAD_MUTEX_INITIALIZER;

static __u32 proc_slot(__u32 pid, int i)
{
	return (pid * 2654435761u + (__u32)i) & (PROC_SET_SIZE - 1);
}

/* 1 when pid was not in the set and is now */
static int proc_add(__u32 pid)
{
	int i, free_at = -1;

	for (i = 0; i < PROC_SET_SIZE; i++) {
		__u32 k = proc_slot(pid, i);

		if (proc_set[k] == pid)
			return 0;
		if (proc_set[k] == PROC_TOMB && free_at < 0)
			free_at = (int)k;
		if (proc_set[k] == 0) {
			proc_set[free_at >= 0 ? (__u32)free_at : k] = pid;
			return 1;
		}
	}
	if (free_at >= 0) {
		proc_set[free_at] = pid;
		return 1;
	}
	return 1;   /* full: announce anyway, it is not remembered */
}

static void proc_del(__u32 pid)
{
	int i;

	for (i = 0; i < PROC_SET_SIZE; i++) {
		__u32 k = proc_slot(pid, i);

		if (proc_set[k] == pid) {
			proc_set[k] = PROC_TOMB;
			return;
		}
		if (proc_set[k] == 0)
			return;
	}
}

/* argv of a process, from /proc: NUL separated, turned into a JSON array */
static void proc_json_cmdline(struct json_ev *e, __u32 pid)
{
	char path[64], buf[4096];
	size_t n = 0, i, start = 0;
	FILE *f;

	snprintf(path, sizeof(path), "/proc/%u/cmdline", pid);
	f = fopen(path, "re");
	if (f) {
		n = fread(buf, 1, sizeof(buf) - 1, f);
		fclose(f);
	}
	if (!n)
		return;   /* gone already, or a kernel thread */
	buf[n] = '\0';
	json_arr_begin(e, "cmdline");
	for (i = 0; i <= n; i++) {
		if (i == n || buf[i] == '\0') {
			if (i > start)
				json_strn(e, NULL, buf + start, i - start);
			start = i + 1;
		}
	}
	json_arr_end(e);
}

static void proc_write_start(__u32 pid, __u32 ppid, const char *comm, const char *via, __u64 ts)
{
	struct json_ev e;

	json_begin(&e, "process.start", ts);
	json_int(&e, "pid", pid);
	if (ppid)
		json_int(&e, "ppid", ppid);
	json_str(&e, "comm", comm);
	json_str(&e, "via", via);
	/* at a fork the child still runs the parent's program: its own command
	 * line comes with the exec, if any */
	if (strcmp(via, "fork") != 0)
		proc_json_cmdline(&e, pid);
	json_emit(&e);
}

static void proc_emit_start(__u32 pid, __u32 ppid, const char *comm, const char *via, __u64 ts)
{
	pthread_mutex_lock(&proc_lock);
	if (!proc_add(pid)) {
		pthread_mutex_unlock(&proc_lock);
		return;
	}
	pthread_mutex_unlock(&proc_lock);
	proc_write_start(pid, ppid, comm, via, ts);
}

/*
 * An Android app process switches to the app uid while it still is zygote's
 * child ("main", "zygote64"): the name of the app comes a few milliseconds
 * later. Its start is told PROC_PENDING_NS after the switch (with the
 * switch's timestamp), its exit tells it at once.
 */
#define PROC_PENDING_MAX 64
#define PROC_PENDING_NS (300ull * 1000000ull)
static struct {
	__u32 pid;
	__u64 ts, due;
	char comm[32];   /* a task comm is 16 bytes */
} proc_pending[PROC_PENDING_MAX];
static int proc_pending_n;

static __u64 proc_mono_ns(void)
{
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);
	return (__u64)t.tv_sec * 1000000000ull + (__u64)t.tv_nsec;
}

/* comm from /proc, or the one the kernel reported when it is gone */
static void proc_comm_now(__u32 pid, char *comm, size_t len)
{
	char path[64];
	FILE *f;

	snprintf(path, sizeof(path), "/proc/%u/comm", pid);
	f = fopen(path, "re");
	if (!f)
		return;
	if (fgets(comm, (int)len, f))
		comm[strcspn(comm, "\n")] = '\0';
	fclose(f);
}

/* all: every one; else the ones due, and pid's */
static void proc_flush_pending(int all, __u32 pid)
{
	__u64 now = proc_mono_ns();
	int i = 0;

	while (i < proc_pending_n) {
		if (all || proc_pending[i].pid == pid || proc_pending[i].due <= now) {
			proc_comm_now(proc_pending[i].pid, proc_pending[i].comm, sizeof(proc_pending[i].comm));
			proc_write_start(proc_pending[i].pid, 0, proc_pending[i].comm, "uid", proc_pending[i].ts);
			proc_pending[i] = proc_pending[--proc_pending_n];
		} else {
			i++;
		}
	}
}

static void proc_defer_start(__u32 pid, const char *comm, __u64 ts)
{
	pthread_mutex_lock(&proc_lock);
	if (!proc_add(pid)) {
		pthread_mutex_unlock(&proc_lock);
		return;
	}
	pthread_mutex_unlock(&proc_lock);
	if (proc_pending_n == PROC_PENDING_MAX) {
		proc_write_start(pid, 0, comm, "uid", ts);
		return;
	}
	proc_pending[proc_pending_n].pid = pid;
	proc_pending[proc_pending_n].ts = ts;
	proc_pending[proc_pending_n].due = proc_mono_ns() + PROC_PENDING_NS;
	snprintf(proc_pending[proc_pending_n].comm, sizeof(proc_pending[0].comm), "%s", comm);
	proc_pending_n++;
}

static int proc_event_handler(void *ctx, void *data, size_t size)
{
	const struct proc_event_t *ev = data;
	char comm[sizeof(ev->comm) + 1];
	__u64 ts = json_boot_to_wall(ev->ts_ns);
	struct json_ev e;

	if (size < sizeof(*ev))
		return 0;
	memcpy(comm, ev->comm, sizeof(ev->comm));
	comm[sizeof(ev->comm)] = '\0';

	switch (ev->type) {
	case EP_PROC_FORK:
		proc_emit_start(ev->pid, ev->ppid, comm, "fork", ts);
		break;
	case EP_PROC_UID:
		proc_defer_start(ev->pid, comm, ts);
		break;
	case EP_PROC_EXEC:
		/* a -p target is a target from its exec on */
		proc_emit_start(ev->pid, 0, comm, "exec", ts);
		json_begin(&e, "process.exec", ts);
		json_int(&e, "pid", ev->pid);
		json_str(&e, "comm", comm);
		proc_json_cmdline(&e, ev->pid);
		json_emit(&e);
		break;
	case EP_PROC_EXIT:
		proc_flush_pending(0, ev->pid);
		pthread_mutex_lock(&proc_lock);
		proc_del(ev->pid);
		pthread_mutex_unlock(&proc_lock);
		json_begin(&e, "process.exit", ts);
		json_int(&e, "pid", ev->pid);
		json_str(&e, "comm", comm);
		/* the wait status: a signal, or an exit code */
		if (ev->exit_code & 0x7f)
			json_int(&e, "signal", ev->exit_code & 0x7f);
		else
			json_int(&e, "exit_code", (ev->exit_code >> 8) & 0xff);
		json_emit(&e);
		break;
	}
	return 0;
}

/* comm and uid of a running process, from /proc/PID/status */
static int proc_status(__u32 pid, char *comm, size_t commsz, long *uid)
{
	char path[64], line[256];
	FILE *f;

	snprintf(path, sizeof(path), "/proc/%u/status", pid);
	f = fopen(path, "re");
	if (!f)
		return -1;
	comm[0] = '\0';
	*uid = -1;
	while (fgets(line, sizeof(line), f)) {
		if (strncmp(line, "Name:", 5) == 0) {
			char *p = line + 5;

			while (*p == ' ' || *p == '\t')
				p++;
			p[strcspn(p, "\n")] = '\0';
			snprintf(comm, commsz, "%s", p);
		} else if (strncmp(line, "Uid:", 4) == 0) {
			*uid = strtol(line + 4, NULL, 10);
		}
	}
	fclose(f);
	return 0;
}

static void proc_announce_existing(__u32 pid)
{
	char comm[64];
	long uid;

	if (proc_status(pid, comm, sizeof(comm), &uid) == 0)
		proc_emit_start(pid, 0, comm, "existing", 0);
}

/* The targets running before tracing began: every process of the uid, or the
 * attached process and, with -F, the tree below it */
static void proc_scan_existing(int uid, pid_t pid, int follow_fd)
{
	if (uid >= 0) {
		struct dirent *d;
		DIR *dir = opendir("/proc");

		if (!dir)
			return;
		while ((d = readdir(dir)) != NULL) {
			char comm[64];
			long puid;
			__u32 p;

			if (!isdigit((unsigned char)d->d_name[0]))
				continue;
			p = (__u32)strtoul(d->d_name, NULL, 10);
			if (proc_status(p, comm, sizeof(comm), &puid) == 0 && puid == uid)
				proc_emit_start(p, 0, comm, "existing", 0);
		}
		closedir(dir);
		return;
	}
	if (follow_fd >= 0) {
		__u32 key, next;
		int more = bpf_map_get_next_key(follow_fd, NULL, &next) == 0;

		while (more) {
			key = next;
			more = bpf_map_get_next_key(follow_fd, &key, &next) == 0;
			proc_announce_existing(key);
		}
	} else if (pid > 0) {
		proc_announce_existing((__u32)pid);
	}
}

static void *proc_events_poll(void *unused)
{
	(void)unused;
	while (!stop_requested && ring_buffer__poll(proc_rbuf, 100) >= 0)
		proc_flush_pending(0, 0);
	return NULL;
}

/*
 * proc_events_start
 *
 * Description:
 * Switches the process events on, announces the targets already running and
 * starts the thread that reads the kernel's reports. Called once the programs
 * are attached and the follow map is seeded, and before a -p target is let go.
 * Nothing here is fatal: without it the other events still flow.
 *
 * Params:
 * uid: the target uid, or -1
 * pid: the attached process, 0 for a spawned one (its exec announces it)
 * follow_fd: traced_tgids_map with -F, or -1
 */
static void proc_events_start(struct eptracer_bpf *s, int uid, pid_t pid, int follow_fd)
{
	struct bpf_program *uid_progs[] = { s->progs.proc_setresuid, s->progs.proc_setuid };
	__u32 key = 0, on = 1;
	size_t i;

	if (!bpf_program__attach(s->progs.proc_exec))
		log_debug("[?] process.exec events are off: %s", strerror(errno));
	/* the per-syscall tracepoints are missing on some kernels (Android
	 * GKI): then the uid switches are taken from raw_syscalls/sys_exit */
	for (i = 0; uid >= 0 && i < sizeof(uid_progs) / sizeof(*uid_progs); i++)
		if (!bpf_program__attach(uid_progs[i])) {
			log_debug("[?] %s not attached: %s", bpf_program__name(uid_progs[i]),
				  strerror(errno));
			if (!uid_raw_link) {
				uid_raw_link = bpf_program__attach(s->progs.proc_uid_raw);
				if (!uid_raw_link)
					log_info("[?] App processes are announced late: no uid switch tracepoint (%s)",
						 strerror(errno));
			}
		}

	proc_rbuf = ring_buffer__new(bpf_map__fd(s->maps.proc_rb), proc_event_handler, NULL, NULL);
	if (!proc_rbuf) {
		log_error("[!] Process events are off: cannot read their ring buffer");
		return;
	}
	if (bpf_map_update_elem(bpf_map__fd(s->maps.proc_events_map), &key, &on, BPF_ANY) < 0) {
		log_error("[!] Process events are off: %s", strerror(errno));
		return;
	}
	/* on before the scan: a process starting meanwhile is reported by the
	 * kernel, found by the scan, or both, and the set keeps one */
	proc_scan_existing(uid, pid, follow_fd);
	if (pthread_create(&proc_thread, NULL, proc_events_poll, NULL) == 0)
		proc_thread_started = 1;
}

static void proc_events_stop(void)
{
	bpf_link__destroy(uid_raw_link);
	uid_raw_link = NULL;
	if (proc_thread_started) {
		pthread_join(proc_thread, NULL);
		proc_thread_started = 0;
	}
	/* what is still queued: the last exits */
	if (proc_rbuf) {
		ring_buffer__consume(proc_rbuf);
		ring_buffer__free(proc_rbuf);
		proc_flush_pending(1, 0);
		proc_rbuf = NULL;
	}
}
