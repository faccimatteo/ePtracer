#include <errno.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <linux/perf_event.h>

static struct perf_buffer *perf_buf = NULL;
/* 1 once samples are being taken and read, -1 if that failed: a spawned
 * target is held until then (see wait_for_stack_tracer) */
static volatile int stack_tracer_ready = 0;

static long perf_event_open(struct perf_event_attr *hw_event, pid_t pid, int cpu, int group_fd,
			    unsigned long flags)
{
	return syscall(__NR_perf_event_open, hw_event, pid, cpu, group_fd, flags);
}

/*
 * print_frame
 *
 * Description:
 * Prints user or kernel stack frame single reference.
 *
 * Params:
 * const char *name: function's name.
 * uintptr_t input_addr: 
 * uintptr_t addr: 
 * uint64_t offset: offset from stack base address.
 * const blaze_symbolize_code_info* code_info: information obtained from blaze related 
 * to the stack address.
 */
static void print_frame(
	const char *name, 
	uintptr_t input_addr,
	uintptr_t addr,
	uint64_t offset,
	const blaze_symbolize_code_info* code_info
)
{
    /* If an input address is specified, we have a new symbol we can print. */
	if (input_addr != 0) {
		printf("0x%016lx: %s @ 0x%lx+0x%lx", input_addr, name, addr, offset);
		/* Log stack tracing information if */
		if (code_info != NULL && code_info->dir != NULL && code_info->file != NULL) {
			printf(" %s/%s:%u", code_info->dir, code_info->file, code_info->line);
		} else if (code_info != NULL && code_info->file != NULL) {
			printf(" %s:%u", code_info->file, code_info->line);
		} else {
			printf("\n");
		}
    } else {
		printf("%16s  %s\n", "", name);

		if (code_info != NULL && code_info->dir != NULL && code_info->file != NULL) {
			printf("@ %s/%s:%u [inlined]\n", code_info->dir, code_info->file, code_info->line);
		} else if (code_info != NULL && code_info->file != NULL) {
			printf("@ %s:%u [inlined]\n", code_info->file, code_info->line);
		} else {
			printf("[inlined]\n");
		}
    }
}

/*
 * show_stack_trace
 *
 * Description:
 * Recover information from stack addresses and output formatted symbolic stack frames.
 *
 * Params:
 * __u64 *stack: stack pointer used to recover stack data.
 * int stack_sz: stack size.
 * pid_t pid: process id. 
 *
 * */
static void show_stack_trace(const __u64 *stack, unsigned long stack_sz, pid_t pid)
{
	const struct blaze_symbolize_inlined_fn* inlined;
	const struct blaze_sym *sym;
	struct sym_frames f;
	unsigned long i, j;

	symbolize_stack((const uint64_t *)stack, stack_sz, pid, &f);
	for (i = 0; i < f.n; i++) {
		sym = f.sym[i];
		if (!sym) {
			if (f.mod[i].path)
				printf("0x%016llx: <no-symbol> %s+0x%llx\n", stack[i],
				       symbolize_basename(f.mod[i].path), (unsigned long long)f.mod[i].off);
			else
				printf("0x%016llx: <no-symbol>\n", stack[i]);
			continue;
		}

		print_frame(sym->name, stack[i], sym->addr, sym->offset, &sym->code_info);

		for (j = 0; j < sym->inlined_cnt; j++) {
		  inlined = &sym->inlined[j];
		  print_frame(inlined->name, 0, 0, 0, &inlined->code_info);
		}
	}
	symbolize_release(&f);
}

/* file:line of a frame, as print_frame shows it */
static void stack_json_code(struct json_ev *e, const blaze_symbolize_code_info *ci)
{
	char path[PATH_MAX];

	if (!ci || !ci->file)
		return;
	if (ci->dir)
		snprintf(path, sizeof(path), "%s/%s", ci->dir, ci->file);
	else
		snprintf(path, sizeof(path), "%s", ci->file);
	json_str(e, "file", path);
	json_uint(e, "line", ci->line);
}

/*
 * stack_frames_json
 *
 * Description:
 * The frames of one stack as a JSON array: every frame has its address, and
 * when it resolves, the symbol, the symbol's address and offset, the source
 * line and the functions inlined at that spot.
 */
static void stack_frames_json(struct json_ev *e, const char *key, const __u64 *stack,
			      unsigned long stack_sz, pid_t pid)
{
	struct sym_frames f;
	unsigned long i, j;

	symbolize_stack((const uint64_t *)stack, stack_sz, pid, &f);
	json_arr_begin(e, key);
	for (i = 0; i < f.n; i++) {
		const struct blaze_sym *sym = f.sym[i];

		json_obj_begin(e, NULL);
		json_hex(e, "addr", stack[i]);
		if (sym) {
			json_str(e, "sym", sym->name);
			json_hex(e, "sym_addr", sym->addr);
			json_hex(e, "off", sym->offset);
			if (sym->module)
				json_str(e, "module", sym->module);
			stack_json_code(e, &sym->code_info);
			if (sym->inlined_cnt) {
				json_arr_begin(e, "inlined");
				for (j = 0; j < sym->inlined_cnt; j++) {
					json_obj_begin(e, NULL);
					json_str(e, "sym", sym->inlined[j].name);
					stack_json_code(e, &sym->inlined[j].code_info);
					json_obj_end(e);
				}
				json_arr_end(e);
			}
		} else if (f.mod[i].path) {
			/* no symbol: the file and the offset in it */
			json_str(e, "module", f.mod[i].path);
			json_hex(e, "module_off", f.mod[i].off);
		}
		json_obj_end(e);
	}
	json_arr_end(e);
	symbolize_release(&f);
}

/* Stacks lost because the perf buffer was full: the reader (symbolization)
 * fell behind the samples */
static unsigned long long stacks_lost;
/* -s is on: a lower --stack-freq is then the cure for lost stacks */
static int stacks_sampling;

static void stack_lost_handler(void *ctx, int cpu, __u64 cnt)
{
	static time_t last;
	time_t now = time(NULL);

	(void)ctx;
	(void)cpu;
	stacks_lost += cnt;
	if (now != last) {
		last = now;
		log_info("[-] %llu stacks lost so far: they came faster than they are "
			 "symbolized%s", stacks_lost,
			 stacks_sampling ? "; a lower --stack-freq keeps up" : "");
	}
}

/* The --stack-at probe a stack was taken at, "lib.so+0x1234" in buf */
static const char *stack_probe_name(const struct stack_trace_t *t, char *buf, size_t len)
{
	char path[PATH_MAX];
	uint64_t off;
	int i;

	if (t->user_stack_size <= 0 ||
	    symbolize_file_offset(t->pid, t->user_stack[0], path, sizeof(path), &off) < 0)
		path[0] = '\0', off = 0;
	i = stack_at_which(path[0] ? path : NULL, off);
	if (i < 0)
		return NULL;
	snprintf(buf, len, "%s+0x%llx", stack_probes[i].path, stack_probes[i].off);
	return buf;
}

/* What made the stack be taken, for an event-triggered one: nothing for a
 * sample */
static void stack_trigger_json(struct json_ev *e, const struct stack_trace_t *t)
{
	char buf[PATH_MAX + 32];
	const char *name;

	switch (t->trigger) {
	case STACK_SYSCALL:
		json_obj_begin(e, "trigger");
		json_str(e, "kind", "syscall");
		name = stack_syscall_name(t->trigger_arg);
		if (name)
			json_str(e, "syscall", name);
		json_int(e, "nr", t->trigger_arg);
		json_obj_end(e);
		break;
	case STACK_SIGNAL:
		json_obj_begin(e, "trigger");
		json_str(e, "kind", "signal");
		name = stack_signal_name((int)t->trigger_arg);
		if (name)
			json_str(e, "signal", name);
		json_int(e, "sig", t->trigger_arg);
		json_int(e, "code", (int)(t->trigger_arg2 >> 32));
		json_int(e, "to", (int)(__u32)t->trigger_arg2);
		json_obj_end(e);
		break;
	case STACK_HTTP:
		json_obj_begin(e, "trigger");
		json_str(e, "kind", "http");
		json_str(e, "proto", t->trigger_arg == HTTP_PROTO_HTTP1_REQ ? "http/1.1" : "h2");
		json_uint(e, "conn", t->trigger_arg2);
		json_obj_end(e);
		break;
	case STACK_PROBE:
		json_obj_begin(e, "trigger");
		json_str(e, "kind", "probe");
		name = stack_probe_name(t, buf, sizeof(buf));
		if (name)
			json_str(e, "at", name);
		json_obj_end(e);
		break;
	}
}

/* The same for the text output, one line */
static void stack_trigger_text(const struct stack_trace_t *t)
{
	char buf[PATH_MAX + 32];
	const char *name;

	switch (t->trigger) {
	case STACK_SYSCALL:
		name = stack_syscall_name(t->trigger_arg);
		if (name)
			printf("Trigger -> system call %s\n", name);
		else
			printf("Trigger -> system call %u\n", t->trigger_arg);
		break;
	case STACK_SIGNAL:
		name = stack_signal_name((int)t->trigger_arg);
		printf("Trigger -> signal %s (%u) code %d to %d\n", name ? name : "?", t->trigger_arg,
		       (int)(t->trigger_arg2 >> 32), (int)(__u32)t->trigger_arg2);
		break;
	case STACK_PROBE:
		name = stack_probe_name(t, buf, sizeof(buf));
		printf("Trigger -> probe %s\n", name ? name : "(--stack-at)");
		break;
	case STACK_HTTP:
		printf("Trigger -> HTTP request (%s, connection 0x%llx)\n",
		       t->trigger_arg == HTTP_PROTO_HTTP1_REQ ? "HTTP/1" : "HTTP/2",
		       (unsigned long long)t->trigger_arg2);
		break;
	}
}

static void stack_event_json(const struct stack_trace_t *t, int cpu)
{
	struct json_ev e;

	json_begin(&e, "stack", json_boot_to_wall(t->ts_ns));
	json_int(&e, "pid", t->pid);
	json_int(&e, "tid", t->tid);
	json_int(&e, "cpu", cpu);
	stack_trigger_json(&e, t);
	/* bpf_get_stack's result: bytes, or a negative error */
	stack_frames_json(&e, "kernel", t->kern_stack,
			  (long)t->kern_stack_size > 0 ? t->kern_stack_size / sizeof(__u64) : 0, 0);
	stack_frames_json(&e, "user", t->user_stack,
			  t->user_stack_size > 0 ? (unsigned long)t->user_stack_size / sizeof(__u64) : 0,
			  t->pid);
	json_emit(&e);
}

/*
 * stack_event_handler
 *
 * Description:
 * This "perf event" event handler extract stack frames (kernel and user) from kernel 
 * perf event and performs kernel and userspace stack tracing. 
 * Based on how ePtracer has been configured, output will be redirected into stdout or 
 * external logging file. 
 * 
 * Params:
 * void *ctx: perf event's context.
 * int cpu: cpu id processing the event.
 * void *stack_data: pid stack information containing addresses and size.
 * __u32 stack_size: stack size.
 *
 * */
static void stack_event_handler(void *ctx, int cpu, void *stack_data, __u32 stack_size)
{
	const struct stack_trace_t *e = stack_data;
	struct tm *tm;
	char ts[32];
	time_t t;

	if (json_out_enabled()) {
		stack_event_json(e, cpu);
		return;
	}
	time(&t);
	tm = localtime(&t);
	strftime(ts, sizeof(ts), "%H:%M:%S", tm);

	printf("--------------------------------------------------------------\n");
	printf("Time -> %-8s\n", ts);
	printf("PID -> %d\n", e->pid);
	printf("CPU -> %d\n", cpu);
	stack_trigger_text(e);
	
	/* Showing kernel stack events if any */
	if ((long)e->kern_stack_size > 0) {
	    printf("Kernel stack size -> %ld\n", e->kern_stack_size);
		printf("Kernel:\n");
		show_stack_trace(e->kern_stack, e->kern_stack_size / sizeof(__u64), 0);
	} else {
		printf("No Kernel Stack\n");
	}

	/* Showing user stack events if any */
	if (e->user_stack_size > 0) {
	    printf("User stack size -> %d\n", e->user_stack_size);
		printf("Userspace:\n");
		show_stack_trace(e->user_stack, e->user_stack_size / sizeof(__u64), e->pid);
	} else {
		printf("No Userspace Stack\n");
	}
	printf("--------------------------------------------------------------\n");
	/* Keep events spaced by one line */
	printf("\n");

}

void *stack_tracer(void *stack_tracer_arguments)
{
	bool *online_mask = NULL;
	int num_online_cpus = 0;
	int ret = 0, num_cpus = 0;
	int pid = -1, cpu = 0, i = 0;
	struct perf_event_attr attr;
	struct bpf_link **links;
    struct eptracer_bpf *skel;
	int *perfds = NULL;
	int sample_freq;
    long perfd;

	/* Getting necessary params */
	online_mask = ((struct stack_tracer_args*) stack_tracer_arguments)->online_mask;
	num_cpus = ((struct stack_tracer_args*) stack_tracer_arguments)->num_cpus;
	num_online_cpus = ((struct stack_tracer_args*) stack_tracer_arguments)->num_online_cpus;
    skel = ((struct stack_tracer_args*) stack_tracer_arguments)->skel;
	sample_freq = ((struct stack_tracer_args*) stack_tracer_arguments)->sample_freq;
	stacks_sampling = sample_freq > 0;

	/* Setting up performance monitoring for cpus */
	perfds = malloc(num_cpus * sizeof(int));
	for (i = 0; i < num_cpus; i++) {
		perfds[i] = -1;
	}

	links = calloc(num_cpus, sizeof(struct bpf_link *));
	
	memset(&attr, 0, sizeof(attr));
	//attr.type = PERF_TYPE_HARDWARE;
	attr.type = PERF_TYPE_SOFTWARE;
	attr.size = sizeof(attr);
	// attr.config = PERF_COUNT_HW_CPU_CYCLES;
	attr.config = PERF_COUNT_SW_CPU_CLOCK;
	attr.sample_freq = (__u64)sample_freq;
	attr.freq = 1;
	/* Configuring perf event sample type */
	attr.sample_type = PERF_SAMPLE_STACK_USER | PERF_SAMPLE_CALLCHAIN;


	/* Setting up performance monitoring for cpus: only for -s, the stacks of
	 * --stack-on/--stack-at come through the same buffer without it */
	for (cpu = 0; sample_freq > 0 && cpu < num_cpus; cpu++) {
		/* skip offline/not present CPUs */
		if (cpu >= num_online_cpus || !online_mask[cpu])
			continue;
		
		/* Set up performance monitoring on a CPU/Core */
		perfd = perf_event_open(&attr, pid, cpu, -1, PERF_FLAG_FD_CLOEXEC);
		if (perfd < 0) {
			log_error("[!] Fail to set up performance monitor on a CPU/Core\n");
			stack_tracer_ready = -1;
			return NULL;
		}
		perfds[cpu] = perfd;

		/* Assign each CPU a BPF program to analyze stack traces */
		links[cpu] = bpf_program__attach_perf_event(skel->progs.get_stacktrace, perfd);
		if (!links[cpu]) {
			stack_tracer_ready = -1;
			return NULL;
		}
	}

	/* PERF EVENT INITIALIZATION PART */

	log_debug("[+] Creating blaze symbolizer...\n");
	if (symbolize_init() < 0) {
		log_error("Fail to create a symbolizer\n");
		stack_tracer_ready = -1;
		return NULL;
	}
	log_debug("[+] Successfully created blaze symbolizer\n");
	switch (symbolize_kallsyms_snapshot()) {
	case 1:
		log_info("[+] Kernel symbols: /proc/kallsyms hides its addresses "
			 "(kptr_restrict), read once with it lowered for an instant");
		break;
	case -1:
		log_info("[-] Kernel symbols unavailable: /proc/kallsyms hides its "
			 "addresses, kernel frames stay unnamed");
		break;
	}

	log_debug("[+] Creating a BPF perfbuffer manager...\n");
	/* 1 MiB per CPU, about 600 stacks: an app starting makes hundreds of
	 * mprotect() in a burst, while the symbolizer still reads every library
	 * for the first time */
	perf_buf = perf_buffer__new(bpf_map__fd(skel->maps.perfmap), 256, stack_event_handler,
				    stack_lost_handler, NULL, NULL);
	if (!perf_buf) {
		log_error("[!] Error creating perf buffer manager\n");
		stack_tracer_ready = -1;
		return NULL;
	}
	log_debug("[+] Perf buffer successfully created\n");
	stack_tracer_ready = 1;
	log_debug("[+] Polling events from perf buffer...\n");
	while (!stop_requested && (ret = perf_buffer__poll(perf_buf, 100)) >= 0) {}
	if (stacks_lost)
		log_info("[-] %llu stacks lost in all", stacks_lost);
	/* the last events were handled above: the kallsyms copy can go */
	symbolize_fini();
	return NULL;
}
