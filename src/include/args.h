#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "argparse.h"

struct arguments
{
	char *log_file;
	char *program;
	char *process_pid;
	char *ssl_lib;
	int   follow_forks;
	int   show_stacktrace;
	int   show_syscall;
	int   show_http;
	int   tls_only;
	int   http_only;
	int   http_decode;       /* kept for compatibility: decoding is the default */
	int   http_raw;
	int   http_chunks;
	char *http_dump_dir;
	char *intercept;
	int   intercept_port;
	char *intercept_ports;
	char *proxy_ca;
	char *tls_mode;
	int   splice_strict;
	int   splice_hold_ms;
	int   bridge_port;
	char *server_proxy;
	char *package;
	int   uid;
	int   no_block_quic;
	int   keep_connections;
	int   verbose;
	int   check;
	int   json;
	int   json_body_max;
	char *stack_on;
	char *stack_at;
	int   stack_freq;
};

static const char *const eptracer_usages[] = {
	"eptracer (-p PROGRAM | -P PID | -a PACKAGE | --uid UID) [-S] [-s] [-H] [-I [PROXY]] [options]",
	NULL,
};

static const char eptracer_epilog[] =
	"\n"
	"Examples:\n"
	"    eptracer -p ./server -S -s           system calls and stack traces of a program\n"
	"    eptracer -P 1234 -S -F               system calls of a running process and its children\n"
	"    eptracer -a com.example.app -S       system calls of an Android app\n"
	"    eptracer -a com.example.app -H       its HTTP traffic, TLS included, printed here\n"
	"    eptracer -a com.example.app -I       its HTTP traffic in the proxy at 127.0.0.1:8080\n"
	"                                         (Burp/Caido: upstream proxy 127.0.0.1:8082)\n"
	"    eptracer -a com.example.app -I -S -s all of it at once\n"
	"    eptracer -a com.example.app -S --stack-on openat,ptrace,signals\n"
	"                                         which code opens files, calls ptrace, crashes";

/* The options after this group are listed by --help-all only */
static const char eptracer_advanced_group[] = "Advanced";

/* -s sampling rate: plenty for a flame graph, and what the symbolizer keeps
 * up with on a phone (10 kHz, the old value, lost most of the samples) */
#define EPTRACER_DEFAULT_STACK_FREQ 999
#define EPTRACER_DEFAULT_STACK_FREQ_STR "999"

/* Default proxy of a bare -I */
#define EPTRACER_DEFAULT_PROXY "127.0.0.1:8080"

static const char eptracer_description[] =
	"\n"
	"              /$$                                                             \n"
	"             | $$                                                             \n"
	"  /00000   /$$$$$$$$    /$$$$$$   /$$$$$$    /$$$$$$   /$$$$$$    /$$$$$$     \n"
	" /00__  00 |_  $$_/    /$$__  $$ |____  $$  /$$____/  /$$__  $$  /$$__  $$    \n"
	"| 00  \\ 00   | $$     | $$  \\__/  /$$$$$$$ | $$      | $$$$$$$$ | $$  \\__/ \n"
	"| 00  | 00   | $$ /$$ | $$       /$$__  $$ | $$      | $$_____/ | $$          \n"
	"| 0000000/   |  $$$$/ | $$      |  $$$$$$$ |  $$$$$$ |  $$$$$$$ | $$          \n"
	"| 10____/     \\___/   |__/       \\_______/  \\______/  \\_______/ |__/      \n"
	"| 10                                                                          \n"
	"| 00                                                  - by umadbro            \n"
	"| 10                                                                          \n"
	"|__/ \n"
	"\n"
	"ePtracer is a process analyzer which is capable of:\n"
	"- tracing process system calls\n"
	"- dumping a process backtrace to get a full overview of its call stack flow\n"
	"- decoding the HTTP traffic it exchanges, TLS included: payloads are read\n"
	"  inside the process itself, so certificate pinning does not apply\n"
	"- putting an intercepting proxy (Burp, Caido) in the path of the traced\n"
	"  process, without configuring the application nor touching the routing:\n"
	"  TLS is spliced, so pinning holds and no proxy CA has to be trusted";

/*
 * eptracer_help_cb
 *
 * Description:
 * -h/--help: the options up to the advanced group, then a pointer to
 * --help-all, which lists them all.
 * */
static int eptracer_help_cb(struct argparse *self, const struct argparse_option *option)
{
	const struct argparse_option *all = self->options;
	struct argparse_option *basic = NULL;
	size_t n = 0;

	(void)option;
	while (all[n].type != ARGPARSE_OPT_END &&
	       !(all[n].type == ARGPARSE_OPT_GROUP && all[n].help == eptracer_advanced_group))
		n++;
	basic = calloc(n + 1, sizeof(*basic));   /* zeroed last entry: OPT_END */
	if (basic) {
		memcpy(basic, all, n * sizeof(*basic));
		self->options = basic;
	}
	argparse_usage(self);
	printf("\nEvery option, the advanced ones included: eptracer --help-all\n");
	exit(EXIT_SUCCESS);
}

/*
 * eptracer_default_proxy
 *
 * Description:
 * -I takes its value optionally: a bare -I/--intercept (last, or followed by
 * another option) means the proxy at EPTRACER_DEFAULT_PROXY. argparse has no
 * optional values, so the default is written into a copy of argv.
 *
 * Return:
 * the argv to parse (argv itself when nothing had to be added).
 * */
static char **eptracer_default_proxy(int *argc, char **argv)
{
	char **out = NULL;
	int i = 0, n = 0, extra = 0;

	for (i = 1; i < *argc; i++) {
		if (strcmp(argv[i], "--") == 0)
			break;
		if ((strcmp(argv[i], "-I") == 0 || strcmp(argv[i], "--intercept") == 0) &&
		    (i + 1 == *argc || argv[i + 1][0] == '-'))
			extra++;
	}
	if (!extra)
		return argv;
	out = calloc((size_t)*argc + (size_t)extra + 1, sizeof(*out));
	if (!out)
		return argv;
	for (i = 0; i < *argc; i++) {
		out[n++] = argv[i];
		if (i > 0 && (strcmp(argv[i], "-I") == 0 || strcmp(argv[i], "--intercept") == 0) &&
		    (i + 1 == *argc || argv[i + 1][0] == '-'))
			out[n++] = (char *)EPTRACER_DEFAULT_PROXY;
	}
	*argc = n;
	return out;
}

static int parse_args(int argc, char **argv, struct arguments *args)
{
	struct argparse_option opts[] = {
		OPT_BOOLEAN('h', "help",            NULL,                   "show the common options and exit", eptracer_help_cb, 0, OPT_NONEG),
		OPT_BOOLEAN( 0 , "help-all",        NULL,                   "show every option and exit", argparse_help_cb, 0, OPT_NONEG),

		OPT_GROUP("Target (one of)"),
		OPT_STRING ('p', "program",         &args->program,         "program to spawn and trace",    NULL, 0, 0),
		OPT_STRING ('P', "pid",             &args->process_pid,     "PID to attach to",              NULL, 0, 0),
		OPT_STRING ('a', "package",         &args->package,         "Android app: every process of the package, started now or later", NULL, 0, 0),
		OPT_INTEGER( 0 , "uid",             &args->uid,             "every process running as this uid", NULL, 0, 0),
		OPT_BOOLEAN('F', "follow-forks",    &args->follow_forks,    "trace the child processes of the target too", NULL, 0, 0),

		OPT_GROUP("What to trace (any combination)"),
		OPT_BOOLEAN('S', "show-syscall",    &args->show_syscall,    "system calls",                  NULL, 0, 0),
		OPT_BOOLEAN('s', "show-stacktrace", &args->show_stacktrace, "stack traces",                  NULL, 0, 0),
		OPT_BOOLEAN('H', "show-http",       &args->show_http,       "HTTP traffic, TLS included, printed here with bodies decoded", NULL, 0, 0),
		OPT_STRING ( 0 , "stack-on",        &args->stack_on,        "stack of the target at each of these system calls (comma separated names, e.g. openat,mprotect,ptrace) and, with 'signals', at each fault signal it raises (SIGSEGV, SIGTRAP, SIGABRT...); with 'http' and -H, at each request it sends", NULL, 0, 0),
		OPT_STRING ( 0 , "stack-at",        &args->stack_at,        "stack of the target at each call of FILE+OFFSET (comma separated), the form -s prints frames without a symbol in: /system/lib64/libfoo.so+0x1234", NULL, 0, 0),
		OPT_STRING ('I', "intercept",       &args->intercept,       "HTTP traffic through a proxy (Burp, Caido) at HOST:PORT or PORT, bare -I: " EPTRACER_DEFAULT_PROXY ". TLS spliced: pinning holds, no CA to trust", NULL, 0, 0),

		OPT_GROUP("Output"),
		OPT_STRING ('f', "log-file",        &args->log_file,        "log to FILE instead of stdout", NULL, 0, 0),
		OPT_BOOLEAN('v', "verbose",         &args->verbose,         "verbose debug output",          NULL, 0, 0),
		OPT_BOOLEAN( 0 , "json",            &args->json,            "machine-readable output: one JSON event per line on stdout (NDJSON), logs on stderr; a closed stdin stops the tracer", NULL, 0, 0),
		OPT_BOOLEAN( 0 , "check",           &args->check,           "check whether this kernel can run ePtracer, then exit", NULL, 0, 0),

		OPT_GROUP(eptracer_advanced_group),
		OPT_STRING ('L', "ssl-lib",         &args->ssl_lib,         "comma separated TLS libraries to hook, every known ABI is tried on each (default: autodetect OpenSSL, NSS, GnuTLS, wolfSSL, mbedTLS)", NULL, 0, 0),
		OPT_BOOLEAN('t', "tls-only",        &args->tls_only,        "-H: capture TLS traffic only, ignore cleartext sockets", NULL, 0, 0),
		OPT_BOOLEAN('o', "http-only",       &args->http_only,       "-H: drop captured payloads that do not look like HTTP", NULL, 0, 0),
		OPT_BOOLEAN( 0 , "raw",             &args->http_raw,        "-H: print the messages exactly as exchanged, bodies still chunked or compressed", NULL, 0, 0),
		OPT_BOOLEAN('d', "http-decode",     &args->http_decode,     "-H: unchunk and decompress bodies (the default; kept for compatibility)", NULL, 0, 0),
		OPT_STRING ('D', "http-dump-dir",   &args->http_dump_dir,   "-H: write each raw message to its own file in DIR", NULL, 0, 0),
		OPT_BOOLEAN( 0 , "http-chunks",     &args->http_chunks,     "-H: show the captured chunks live instead of reassembling messages", NULL, 0, 0),
		OPT_STRING ( 0 , "tls-mode",        &args->tls_mode,        "-I: 'splice' (default) or 'mitm', where the proxy presents its own certificate to the app, which has to trust it", NULL, 0, 0),
		OPT_STRING ( 0 , "proxy-ca",        &args->proxy_ca,        "-I mitm: proxy CA certificate to trust for the spawned process (PEM or DER); autodetected from the proxy when omitted", NULL, 0, 0),
		OPT_STRING ( 0 , "server-proxy",    &args->server_proxy,    "-I splice: reach the real servers through this HTTP proxy at HOST:PORT (CONNECT by host name), for servers only that proxy can reach or resolve", NULL, 0, 0),
		OPT_INTEGER( 0 , "bridge-port",     &args->bridge_port,     "-I: port the proxy uses as its upstream proxy (default: 8082)", NULL, 0, 0),
		OPT_INTEGER( 0 , "intercept-port",  &args->intercept_port,  "-I: loopback port the redirected connections land on (default: a free one)", NULL, 0, 0),
		OPT_STRING ( 0 , "intercept-ports", &args->intercept_ports, "-I: comma separated destination ports to intercept (default: every TCP port)", NULL, 0, 0),
		OPT_BOOLEAN( 0 , "keep-connections", &args->keep_connections, "-I: leave alone the connections the target opened before ePtracer started (by default they are closed, so the app reconnects through the proxy)", NULL, 0, 0),
		OPT_BOOLEAN( 0 , "no-block-quic",   &args->no_block_quic,   "-I splice: do not refuse the target's UDP/443 (leave QUIC/HTTP3 flowing, uncaptured)", NULL, 0, 0),
		OPT_BOOLEAN( 0 , "splice-strict",   &args->splice_strict,   "-I splice: close a connection rather than let through anything the proxy could not see (no key, TLS 1.2, not HTTP)", NULL, 0, 0),
		OPT_INTEGER( 0 , "splice-hold-ms",  &args->splice_hold_ms,  "-I splice: how long a client record waits for its key (default: 200)", NULL, 0, 0),
		OPT_INTEGER( 0 , "stack-freq",      &args->stack_freq,      "-s: samples per second on each CPU (default: " EPTRACER_DEFAULT_STACK_FREQ_STR ")", NULL, 0, 0),
		OPT_INTEGER( 0 , "json-body-max",   &args->json_body_max,   "--json: HTTP bodies are cut at this many bytes, \"truncated\":true (default: 1048576)", NULL, 0, 0),
		OPT_END(),
	};

	struct argparse argparse;
	argv = eptracer_default_proxy(&argc, argv);
	argparse_init(&argparse, opts, eptracer_usages, 0);
	argparse_describe(&argparse, eptracer_description, eptracer_epilog);
	argparse_parse(&argparse, argc, (const char **)argv);
	return 0;
}
