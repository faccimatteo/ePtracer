
/* Permit pretty deep stack traces */
#define MAX_STACK_RAWTP 100
#define MAX_PROGRAM_STRING_LEN 100
#define MAX_PROGRAM_TO_TRACE 10
/* Processes followed at once when the descendants of the target are traced */
#define MAX_TRACED_PROCESSES 4096

/* Why a stack was taken: a periodic sample (-s), or an event of the target
 * (--stack-on, --stack-at). Only samples are a measure of where time goes. */
enum stack_trigger {
	STACK_SAMPLE = 0,
	STACK_SYSCALL,   /* trigger_arg: the system call number */
	STACK_SIGNAL,    /* trigger_arg: signal, trigger_arg2: code << 32 | receiving pid */
	STACK_PROBE,     /* a --stack-at uprobe: the probe is told by the first frame */
	STACK_HTTP,      /* a write starting an HTTP request: trigger_arg: enum
	                  * http_protocol, trigger_arg2: the connection (stream_id) */
};

/* stack_cfg_map flags */
#define STACK_ON_SYSCALLS (1u << 0)
#define STACK_ON_SIGNALS  (1u << 1)
#define STACK_ON_HTTP     (1u << 2)
/* --stack-on: system call numbers above this are not looked up */
#define STACK_ON_MAX_NR 512

struct stack_trace_t {
  	int pid;
  	int tid;
  	__u64 ts_ns;    /* bpf_ktime_get_boot_ns(), CLOCK_BOOTTIME */
	__u32 trigger;  /* enum stack_trigger */
	__u32 trigger_arg;
	__u64 trigger_arg2;
  	unsigned long kern_stack_size;
  	int user_stack_size;
  	__u64 kern_stack[MAX_STACK_RAWTP];
  	__u64 user_stack[MAX_STACK_RAWTP];
};

/* structure to send argument to stack_tracer thread */
struct stack_tracer_args 
{
	bool *online_mask;
	int num_cpus;
	int num_online_cpus;
    struct eptracer_bpf *skel; 
	int sample_freq;    /* -s: samples per second and CPU, 0: no sampling */
};

void *stack_tracer(void *stack_tracer_arguments);

/* Process lifecycle of the target, for --json (process.* events) */
enum proc_event_type { EP_PROC_FORK, EP_PROC_EXEC, EP_PROC_EXIT, EP_PROC_UID };

struct proc_event_t {
	__u64 ts_ns;      /* bpf_ktime_get_boot_ns() */
	__u32 type;       /* enum proc_event_type */
	__u32 pid;        /* tgid */
	__u32 ppid;       /* fork: the parent */
	__s32 exit_code;  /* exit: the wait status */
	char  comm[16];
};