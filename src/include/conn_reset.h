/*
 * Closing the connections a target opened before the redirect was in place.
 *
 * The redirect (include/http_intercept.h) acts in connect(2): a connection
 * that already exists when ePtracer starts never goes through it, and clients
 * keep their connections alive for minutes — HTTP/2 pools, OkHttp, Cronet, a
 * shared service such as Google Play Services. All of that traffic would reach
 * the server without the proxy ever seeing it.
 *
 * So, once the redirect is attached, the target's established TCP connections
 * are closed from the outside with SOCK_DESTROY (NETLINK_SOCK_DIAG), the same
 * mechanism `ss -K` and Android's netd use. The application sees an aborted
 * connection, which every HTTP client already handles by dialing again — and
 * that new connect(2) is redirected. Nothing is killed, nothing is restarted.
 *
 * Closing must never make a request reach the server twice. A client retries
 * a request whose connection broke before the answer came back, so the one
 * dangerous moment is a request in flight: the server may have acted on it
 * already. A connection is therefore closed only when the kernel shows it idle
 * (tcp_info, read through sock_diag):
 *
 *   - nothing waiting in either queue: no byte unsent, unacknowledged or
 *     unread;
 *   - the server spoke last — the latest data received is more recent than
 *     the latest data sent, so the last thing the client wrote was answered;
 *   - silence in both directions for CONN_RESET_QUIET_MS.
 *
 * A connection that is not idle is looked at again until it is, for as long
 * as ePtracer runs: what TCP shows of an HTTP/2 connection whose client
 * answered the server's PING last is the same as a request waiting for its
 * answer, so it can only be closed once an answer came back and silence
 * followed. The request that wakes it up still bypasses the proxy; the next
 * ones do not, and none is sent twice.
 *
 * Between that check and the close the client could still write a new
 * request. To leave no such window, the socket is frozen first: ePtracer takes
 * a copy of the target's descriptor (pidfd_getfd) and puts it in TCP_REPAIR
 * mode with the send queue selected, where whatever the client writes is
 * queued but never transmitted. The connection is checked again: if a single
 * data segment went out or came in since the first check, it is thawed and
 * waits for its turn; otherwise it is destroyed, and anything written in the
 * meantime dies with it, unsent — the client retries it on the new connection,
 * through the proxy. A connection that cannot be frozen is left open.
 *
 * Only what the redirect would take is considered: TCP, not to a loopback
 * address, and on one of the intercepted ports when they were restricted.
 */

#ifndef EPTRACER_CONN_RESET_H
#define EPTRACER_CONN_RESET_H

#include <sys/types.h>

/* Silence, both ways, before an idle connection may be closed */
#define CONN_RESET_QUIET_MS   3000
/* When to say that some connections are still busy (they keep being watched) */
#define CONN_RESET_NOTICE_MS  60000
/* Pause between two looks at the connections still busy */
#define CONN_RESET_POLL_MS    250

/* Which connections belong to the target */
struct conn_reset_target {
	int   uid;          /* --package/--uid: every socket of that uid; -1 otherwise */
	pid_t pid;          /* -P: the sockets this process holds; 0 otherwise */
	int   tgids_fd;     /* -F: traced_tgids_map, its processes count too; -1 otherwise */
	const unsigned short *ports;   /* destination ports to consider, host order */
	int   port_count;   /* 0: every port */
};

/* How it went */
struct conn_reset_result {
	int found;          /* connections that bypass the redirect */
	int closed;         /* closed while idle */
	int busy;           /* still in use when ePtracer stopped */
	int unfrozen;       /* could not be frozen (no descriptor, no TCP_REPAIR): left open */
	int unsupported;    /* the kernel cannot destroy sockets (no CONFIG_INET_DIAG_DESTROY) */
};

/*
 * Lists the target's TCP connections that bypass the redirect. Returns how
 * many, or -1 when sock_diag is not available. The list is kept for
 * conn_reset_run().
 */
int conn_reset_scan(const struct conn_reset_target *t);

/*
 * Closes the connections conn_reset_scan() found, each once idle (see above).
 * Blocks until all are closed or gone, or *running drops to 0. Fills *res.
 */
void conn_reset_run(volatile int *running, struct conn_reset_result *res);

#endif /* EPTRACER_CONN_RESET_H */
