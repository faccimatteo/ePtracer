/*
 * Closing the target's pre-existing connections, so that it dials again
 * through the redirect — only while idle, so that no request reaches the
 * server twice. Rationale in include/conn_reset.h.
 */

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <linux/inet_diag.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/sock_diag.h>
#include <netinet/in.h>
#include <bpf/bpf.h>

#include "conn_reset.h"

#ifndef SOCK_DESTROY
#define SOCK_DESTROY 21
#endif
#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif
#ifndef SYS_pidfd_getfd
#define SYS_pidfd_getfd 438
#endif

/* linux/tcp.h clashes with netinet/tcp.h, which the rest of ePtracer uses */
#define CONN_RESET_TCP_REPAIR        19
#define CONN_RESET_TCP_REPAIR_QUEUE  20
#define CONN_RESET_TCP_SEND_QUEUE    2
#define CONN_RESET_TCP_REPAIR_ON     1
#define CONN_RESET_TCP_REPAIR_OFF    0

#define CONN_RESET_TCP_ESTABLISHED   1
#define CONN_RESET_TCP_SYN_SENT      2
#define CONN_RESET_TCP_SYN_RECV      3

/* TCP states worth closing: a connection in use, or one being opened */
#define CONN_RESET_STATES ((1u << CONN_RESET_TCP_ESTABLISHED) | (1u << CONN_RESET_TCP_SYN_SENT))
#define CONN_RESET_RECV_BUF 32768

/* The head of the kernel's struct tcp_info, up to the data segment counters
 * (Linux 4.6). Its layout is ABI: fields are only ever appended. */
struct conn_reset_tcp_info {
	__u8  state, ca_state, retransmits, probes, backoff, options, wscale, flags;
	__u32 rto, ato, snd_mss, rcv_mss;
	__u32 unacked, sacked, lost, retrans, fackets;
	__u32 last_data_sent, last_ack_sent, last_data_recv, last_ack_recv;
	__u32 pmtu, rcv_ssthresh, rtt, rttvar, snd_ssthresh, snd_cwnd, advmss, reordering;
	__u32 rcv_rtt, rcv_space;
	__u32 total_retrans;
	__u64 pacing_rate, max_pacing_rate;
	__u64 bytes_acked, bytes_received;
	__u32 segs_out, segs_in;
	__u32 notsent_bytes, min_rtt, data_segs_in, data_segs_out;
};
_Static_assert(offsetof(struct conn_reset_tcp_info, last_data_sent) == 44, "tcp_info layout");
_Static_assert(offsetof(struct conn_reset_tcp_info, data_segs_out) == 156, "tcp_info layout");

/* A descriptor of the target that holds a socket */
struct conn_reset_owner {
	__u32 ino;
	pid_t pid;
	int   fd;
};

/* A connection to close */
struct conn_reset_conn {
	__u8  family;
	struct inet_diag_sockid id;
	__u32 ino;
	pid_t pid;          /* 0: no process of the target holds it */
	int   fd;
	int   done;
};

/* What the kernel says of a connection, right now */
struct conn_reset_snap {
	int   gone;
	__u8  state;
	__u32 rqueue, wqueue;
	struct conn_reset_tcp_info ti;
};

struct conn_reset_vec {
	void  *items;
	size_t len, cap, size;
};

static struct conn_reset_vec conn_reset_conns = { .size = sizeof(struct conn_reset_conn) };
static int conn_reset_nl = -1;
static __u32 conn_reset_seq = 1;

static int conn_reset_push(struct conn_reset_vec *v, const void *item)
{
	if (v->len == v->cap) {
		size_t cap = v->cap ? v->cap * 2 : 64;
		void *p = realloc(v->items, cap * v->size);

		if (!p)
			return -1;
		v->items = p;
		v->cap = cap;
	}
	memcpy((char *)v->items + v->len * v->size, item, v->size);
	v->len++;
	return 0;
}

static unsigned long long conn_reset_now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (unsigned long long)ts.tv_sec * 1000ull + (unsigned long long)ts.tv_nsec / 1000000ull;
}

/*
 * Walks /proc/<pid>/fd. With want_ino 0, records every socket descriptor in
 * *owners; otherwise only looks for that socket and returns its fd (-1 if the
 * process does not hold it).
 */
static int conn_reset_walk_fds(pid_t pid, struct conn_reset_vec *owners, __u32 want_ino)
{
	char path[64], link[64];
	struct dirent *de;
	DIR *dir;
	int found = -1;

	snprintf(path, sizeof(path), "/proc/%d/fd", (int)pid);
	dir = opendir(path);
	if (!dir)
		return -1;
	while ((de = readdir(dir))) {
		char fdpath[sizeof(path) + 256];
		unsigned long inode = 0;
		ssize_t n;

		if (de->d_name[0] == '.')
			continue;
		snprintf(fdpath, sizeof(fdpath), "%s/%s", path, de->d_name);
		n = readlink(fdpath, link, sizeof(link) - 1);
		if (n <= 0)
			continue;
		link[n] = 0;
		if (sscanf(link, "socket:[%lu]", &inode) != 1)
			continue;
		if (want_ino) {
			if ((__u32)inode == want_ino) {
				found = atoi(de->d_name);
				break;
			}
			continue;
		}
		if (owners) {
			struct conn_reset_owner o = {
				.ino = (__u32)inode, .pid = pid, .fd = atoi(de->d_name),
			};
			conn_reset_push(owners, &o);
		}
	}
	closedir(dir);
	return found;
}

/* Every process running as uid, ePtracer aside */
static void conn_reset_walk_uid(int uid, struct conn_reset_vec *owners)
{
	struct dirent *de;
	DIR *dir = opendir("/proc");
	pid_t self = getpid();

	if (!dir)
		return;
	while ((de = readdir(dir))) {
		char path[64];
		struct stat st;
		pid_t pid;

		if (de->d_name[0] < '0' || de->d_name[0] > '9')
			continue;
		pid = (pid_t)atoi(de->d_name);
		if (pid == self)
			continue;
		snprintf(path, sizeof(path), "/proc/%d", (int)pid);
		if (stat(path, &st) < 0 || st.st_uid != (uid_t)uid)
			continue;
		conn_reset_walk_fds(pid, owners, 0);
	}
	closedir(dir);
}

static const struct conn_reset_owner *conn_reset_owner_of(const struct conn_reset_vec *owners,
							  __u32 ino)
{
	const struct conn_reset_owner *o = owners->items;

	for (size_t i = 0; i < owners->len; i++)
		if (o[i].ino == ino)
			return &o[i];
	return NULL;
}

/* The same test the redirect makes: loopback stays local, never redirected */
static int conn_reset_dst_redirectable(__u8 family, const __be32 *dst)
{
	const __u8 *b = (const __u8 *)dst;

	if (family == AF_INET)
		return b[0] != 127 && dst[0] != 0;

	/* ::1, :: and v4-mapped loopback */
	if (dst[0] == 0 && dst[1] == 0) {
		if (dst[2] == 0 && (dst[3] == 0 || dst[3] == htonl(1)))
			return 0;
		if (dst[2] == htonl(0xffff) && b[12] == 127)
			return 0;
	}
	return 1;
}

static int conn_reset_port_wanted(const struct conn_reset_target *t, unsigned short port)
{
	if (t->port_count <= 0)
		return 1;
	for (int i = 0; i < t->port_count; i++)
		if (t->ports[i] == port)
			return 1;
	return 0;
}

static int conn_reset_send(__u16 type, __u16 flags, __u8 family, __u32 states, __u8 ext,
			   const struct inet_diag_sockid *id, __u32 seq)
{
	struct {
		struct nlmsghdr nlh;
		struct inet_diag_req_v2 req;
	} msg;
	struct sockaddr_nl sa = { .nl_family = AF_NETLINK };

	memset(&msg, 0, sizeof(msg));
	msg.nlh.nlmsg_len   = sizeof(msg);
	msg.nlh.nlmsg_type  = type;
	msg.nlh.nlmsg_flags = flags;
	msg.nlh.nlmsg_seq   = seq;
	msg.req.sdiag_family   = family;
	msg.req.sdiag_protocol = IPPROTO_TCP;
	msg.req.idiag_states   = states;
	msg.req.idiag_ext      = ext;
	if (id)
		msg.req.id = *id;

	return sendto(conn_reset_nl, &msg, sizeof(msg), 0, (struct sockaddr *)&sa,
		      sizeof(sa)) < 0 ? -1 : 0;
}

/* Dumps one family's TCP sockets and keeps the target's redirectable ones */
static int conn_reset_dump(__u8 family, const struct conn_reset_target *t,
			   const struct conn_reset_vec *owners)
{
	static char buf[CONN_RESET_RECV_BUF];

	if (conn_reset_send(SOCK_DIAG_BY_FAMILY, NLM_F_REQUEST | NLM_F_DUMP, family,
			    CONN_RESET_STATES, 0, NULL, conn_reset_seq++) < 0)
		return -1;

	for (;;) {
		ssize_t n = recv(conn_reset_nl, buf, sizeof(buf), 0);
		struct nlmsghdr *h;

		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (n == 0)
			return 0;
		for (h = (struct nlmsghdr *)buf; NLMSG_OK(h, (size_t)n); h = NLMSG_NEXT(h, n)) {
			const struct conn_reset_owner *o;
			struct conn_reset_conn c = {0};
			struct inet_diag_msg *m;

			if (h->nlmsg_type == NLMSG_DONE)
				return 0;
			if (h->nlmsg_type == NLMSG_ERROR) {
				struct nlmsgerr *e = NLMSG_DATA(h);
				errno = e->error ? -e->error : EIO;
				return -1;
			}
			if (h->nlmsg_len < NLMSG_LENGTH(sizeof(*m)))
				continue;
			m = NLMSG_DATA(h);

			if (!conn_reset_dst_redirectable(m->idiag_family, m->id.idiag_dst))
				continue;
			if (!conn_reset_port_wanted(t, ntohs(m->id.idiag_dport)))
				continue;
			if (t->uid >= 0 && m->idiag_uid != (__u32)t->uid)
				continue;
			o = conn_reset_owner_of(owners, m->idiag_inode);
			/* -P/-F: only what the traced processes hold. --uid: the
			 * uid is the target, a socket nobody of it holds still
			 * counts — it just cannot be frozen, so it stays open */
			if (!o && t->uid < 0)
				continue;

			c.family = m->idiag_family;
			c.id = m->id;
			c.ino = m->idiag_inode;
			c.pid = o ? o->pid : 0;
			c.fd = o ? o->fd : -1;
			if (conn_reset_push(&conn_reset_conns, &c) < 0)
				return -1;
		}
	}
}

/* Reads one connection's state and tcp_info. -1 on a sock_diag failure */
static int conn_reset_query(const struct conn_reset_conn *c, struct conn_reset_snap *s)
{
	char buf[2048];
	__u32 seq = conn_reset_seq++;

	memset(s, 0, sizeof(*s));
	if (conn_reset_send(SOCK_DIAG_BY_FAMILY, NLM_F_REQUEST, c->family, ~0u,
			    1 << (INET_DIAG_INFO - 1), &c->id, seq) < 0)
		return -1;

	for (;;) {
		ssize_t n = recv(conn_reset_nl, buf, sizeof(buf), 0);
		struct nlmsghdr *h = (struct nlmsghdr *)buf;
		struct inet_diag_msg *m;
		struct rtattr *a;
		int alen, have_info = 0;

		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (!NLMSG_OK(h, (size_t)n) || h->nlmsg_seq != seq)
			continue;
		if (h->nlmsg_type == NLMSG_ERROR) {
			/* ENOENT, or ESTALE when the 4-tuple now belongs to
			 * another socket: either way this one is gone */
			s->gone = 1;
			return 0;
		}
		if (h->nlmsg_len < NLMSG_LENGTH(sizeof(*m)))
			return -1;
		m = NLMSG_DATA(h);
		s->state  = m->idiag_state;
		s->rqueue = m->idiag_rqueue;
		s->wqueue = m->idiag_wqueue;

		a = (struct rtattr *)((char *)m + NLMSG_ALIGN(sizeof(*m)));
		alen = (int)h->nlmsg_len - (int)NLMSG_LENGTH(sizeof(*m));
		for (; RTA_OK(a, alen); a = RTA_NEXT(a, alen)) {
			if (a->rta_type != INET_DIAG_INFO)
				continue;
			if (RTA_PAYLOAD(a) < sizeof(s->ti))
				return -1;   /* before Linux 4.6: no segment counters */
			memcpy(&s->ti, RTA_DATA(a), sizeof(s->ti));
			have_info = 1;
		}
		return have_info ? 0 : -1;
	}
}

/*
 * Idle: nothing queued either way, the server spoke last, and both directions
 * have been silent long enough. tcp_info's last_data_* are "milliseconds ago".
 *
 * "The server spoke last" is strict: a client that reads an answer and writes
 * its next request at once does both within the same millisecond, and equal
 * stamps cannot tell that request in flight from an answered one. A tie is
 * taken as busy; the next answer, received later than the request, breaks it.
 */
static int conn_reset_idle(const struct conn_reset_snap *s)
{
	return s->state == CONN_RESET_TCP_ESTABLISHED &&
	       s->rqueue == 0 && s->wqueue == 0 &&
	       s->ti.unacked == 0 && s->ti.notsent_bytes == 0 &&
	       s->ti.last_data_recv < s->ti.last_data_sent &&
	       s->ti.last_data_recv >= CONN_RESET_QUIET_MS;
}

/* A descriptor of ours on the target's socket, or -1 */
static int conn_reset_grab(struct conn_reset_conn *c)
{
	for (int attempt = 0; attempt < 2 && c->pid > 0; attempt++) {
		struct stat st;
		int pidfd, sfd;

		if (c->fd < 0)
			return -1;
		pidfd = (int)syscall(SYS_pidfd_open, c->pid, 0);
		if (pidfd < 0)
			return -1;
		sfd = (int)syscall(SYS_pidfd_getfd, pidfd, c->fd, 0);
		close(pidfd);
		if (sfd < 0)
			return -1;
		if (fstat(sfd, &st) == 0 && S_ISSOCK(st.st_mode) && (__u32)st.st_ino == c->ino)
			return sfd;
		close(sfd);
		/* the fd number now names something else: the socket moved */
		c->fd = conn_reset_walk_fds(c->pid, NULL, c->ino);
	}
	return -1;
}

/*
 * Repair mode with the send queue selected: the client's writes are queued
 * but never transmitted, its reads are untouched. TCP_REPAIR needs
 * CAP_NET_ADMIN and an established socket.
 */
static int conn_reset_freeze(int sfd)
{
	int on = CONN_RESET_TCP_REPAIR_ON, q = CONN_RESET_TCP_SEND_QUEUE;

	if (setsockopt(sfd, IPPROTO_TCP, CONN_RESET_TCP_REPAIR, &on, sizeof(on)) < 0)
		return -1;
	if (setsockopt(sfd, IPPROTO_TCP, CONN_RESET_TCP_REPAIR_QUEUE, &q, sizeof(q)) < 0) {
		int off = CONN_RESET_TCP_REPAIR_OFF;
		setsockopt(sfd, IPPROTO_TCP, CONN_RESET_TCP_REPAIR, &off, sizeof(off));
		return -1;
	}
	return 0;
}

/* Back to normal: whatever was queued meanwhile goes out on retransmission */
static void conn_reset_thaw(int sfd)
{
	int off = CONN_RESET_TCP_REPAIR_OFF;

	if (setsockopt(sfd, IPPROTO_TCP, CONN_RESET_TCP_REPAIR, &off, sizeof(off)) < 0)
		log_debug("[?] cannot leave TCP repair mode: %s", strerror(errno));
}

/* 0 on success (or when the socket is already gone), -errno otherwise */
static int conn_reset_destroy(const struct conn_reset_conn *c)
{
	char buf[256];
	__u32 seq = conn_reset_seq++;

	if (conn_reset_send(SOCK_DESTROY, NLM_F_REQUEST | NLM_F_ACK, c->family, ~0u, 0,
			    &c->id, seq) < 0)
		return -errno;

	for (;;) {
		ssize_t n = recv(conn_reset_nl, buf, sizeof(buf), 0);
		struct nlmsghdr *h = (struct nlmsghdr *)buf;

		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -errno;
		}
		if (!NLMSG_OK(h, (size_t)n) || h->nlmsg_seq != seq)
			continue;
		if (h->nlmsg_type == NLMSG_ERROR) {
			int err = ((struct nlmsgerr *)NLMSG_DATA(h))->error;
			return err == -ENOENT ? 0 : err;
		}
		return 0;
	}
}

static void conn_reset_describe(const struct conn_reset_conn *c, char *out, size_t len)
{
	char ip[INET6_ADDRSTRLEN] = "?";

	inet_ntop(c->family, c->id.idiag_dst, ip, sizeof(ip));
	snprintf(out, len, c->family == AF_INET6 ? "[%s]:%u" : "%s:%u", ip,
		 ntohs(c->id.idiag_dport));
}

enum conn_reset_outcome {
	CONN_RESET_WAIT,        /* in use: look again later */
	CONN_RESET_CLOSED,
	CONN_RESET_GONE,        /* closed or closing by itself */
	CONN_RESET_UNFROZEN,    /* cannot be frozen: left open */
	CONN_RESET_UNSUPPORTED, /* the kernel cannot destroy sockets */
};

/* One attempt at closing c: only if idle, and only frozen */
static enum conn_reset_outcome conn_reset_try(struct conn_reset_conn *c, const char *dst)
{
	struct conn_reset_snap before, after;
	int sfd, err;

	if (conn_reset_query(c, &before) < 0)
		return CONN_RESET_WAIT;
	if (before.gone)
		return CONN_RESET_GONE;
	if (before.state != CONN_RESET_TCP_ESTABLISHED)
		/* still opening: its first request is about to go out */
		return before.state == CONN_RESET_TCP_SYN_SENT ||
		       before.state == CONN_RESET_TCP_SYN_RECV ? CONN_RESET_WAIT : CONN_RESET_GONE;
	if (!conn_reset_idle(&before))
		return CONN_RESET_WAIT;

	sfd = conn_reset_grab(c);
	if (sfd < 0) {
		log_debug("[?] %s: no descriptor of the target to freeze it with (%s), left open",
			  dst, c->pid ? strerror(errno) : "held by no process of the target");
		return CONN_RESET_UNFROZEN;
	}
	if (conn_reset_freeze(sfd) < 0) {
		log_debug("[?] %s: cannot freeze it (TCP_REPAIR: %s), left open", dst, strerror(errno));
		close(sfd);
		return CONN_RESET_UNFROZEN;
	}

	/* Frozen: nothing the client writes from now on leaves the machine. Did
	 * anything move between the first look and the freeze? */
	if (conn_reset_query(c, &after) < 0 || after.gone) {
		close(sfd);
		return after.gone ? CONN_RESET_GONE : CONN_RESET_WAIT;
	}
	if (after.state != CONN_RESET_TCP_ESTABLISHED || after.rqueue != 0 ||
	    after.ti.data_segs_out != before.ti.data_segs_out ||
	    after.ti.data_segs_in != before.ti.data_segs_in) {
		conn_reset_thaw(sfd);
		close(sfd);
		log_debug("[?] %s: became active right before the close, waiting", dst);
		return CONN_RESET_WAIT;
	}

	err = conn_reset_destroy(c);
	if (err)
		conn_reset_thaw(sfd);
	close(sfd);
	if (err == 0) {
		log_info("[x] Closed the pre-existing connection to %s, idle for %u ms%s: the "
			 "app reconnects, through the proxy", dst,
			  before.ti.last_data_recv,
			  after.wqueue ? " (a request written meanwhile was held, never sent)" : "");
		return CONN_RESET_CLOSED;
	}
	if (err == -EOPNOTSUPP)
		return CONN_RESET_UNSUPPORTED;
	log_debug("[?] cannot close the connection to %s: %s", dst, strerror(-err));
	return CONN_RESET_WAIT;
}

/*
 * conn_reset_scan
 *
 * Description:
 * Documented in include/conn_reset.h.
 * */
int conn_reset_scan(const struct conn_reset_target *t)
{
	struct conn_reset_vec owners = { .size = sizeof(struct conn_reset_owner) };
	__u8 families[] = { AF_INET, AF_INET6 };

	conn_reset_conns.len = 0;

	if (t->uid >= 0) {
		conn_reset_walk_uid(t->uid, &owners);
	} else {
		if (t->pid > 0)
			conn_reset_walk_fds(t->pid, &owners, 0);
		if (t->tgids_fd >= 0) {
			__u32 key, next, *prev = NULL;

			while (bpf_map_get_next_key(t->tgids_fd, prev, &next) == 0) {
				if ((pid_t)next != t->pid)
					conn_reset_walk_fds((pid_t)next, &owners, 0);
				key = next;
				prev = &key;
			}
		}
		if (!owners.len)
			return 0;
	}

	if (conn_reset_nl < 0)
		conn_reset_nl = socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, NETLINK_SOCK_DIAG);
	if (conn_reset_nl < 0) {
		free(owners.items);
		return -1;
	}

	for (size_t f = 0; f < sizeof(families); f++)
		if (conn_reset_dump(families[f], t, &owners) < 0)
			log_debug("[?] sock_diag dump (family %u): %s", families[f], strerror(errno));

	free(owners.items);
	return (int)conn_reset_conns.len;
}

/*
 * conn_reset_run
 *
 * Description:
 * Documented in include/conn_reset.h.
 * */
void conn_reset_run(volatile int *running, struct conn_reset_result *res)
{
	unsigned long long notice = conn_reset_now_ms() + CONN_RESET_NOTICE_MS;
	struct conn_reset_conn *conns = conn_reset_conns.items;
	size_t pending = conn_reset_conns.len;

	memset(res, 0, sizeof(*res));
	res->found = (int)conn_reset_conns.len;

	while (pending && *running) {
		for (size_t i = 0; i < conn_reset_conns.len && *running; i++) {
			struct conn_reset_conn *c = &conns[i];
			char dst[INET6_ADDRSTRLEN + 10];
			enum conn_reset_outcome r;

			if (c->done)
				continue;
			conn_reset_describe(c, dst, sizeof(dst));
			r = conn_reset_try(c, dst);
			if (r == CONN_RESET_WAIT)
				continue;
			c->done = 1;
			pending--;
			if (r == CONN_RESET_CLOSED)
				res->closed++;
			else if (r == CONN_RESET_UNFROZEN)
				res->unfrozen++;
			else if (r == CONN_RESET_UNSUPPORTED)
				res->unsupported++;
		}
		/* without SOCK_DESTROY, waiting for the others is pointless */
		if (res->unsupported) {
			res->unsupported += (int)pending;
			pending = 0;
		}
		if (!pending)
			break;
		/* No giving up: a busy connection is closed at its first idle
		 * moment, however late. Say once why some are still open */
		if (notice && conn_reset_now_ms() >= notice) {
			notice = 0;
			log_info("[+] %zu connection%s opened before ePtracer started %s still in "
				 "use: %s closed at %s first idle moment (an answer, then %d s of "
				 "silence). Until then %s traffic bypasses the proxy", pending,
				 pending == 1 ? "" : "s", pending == 1 ? "is" : "are",
				 pending == 1 ? "it is" : "each is", pending == 1 ? "its" : "their",
				 CONN_RESET_QUIET_MS / 1000, pending == 1 ? "its" : "their");
		}
		for (int slept = 0; slept < CONN_RESET_POLL_MS && *running; slept += 50)
			usleep(50 * 1000);
	}

	for (size_t i = 0; i < conn_reset_conns.len && pending; i++) {
		char dst[INET6_ADDRSTRLEN + 10];

		if (conns[i].done)
			continue;
		conn_reset_describe(&conns[i], dst, sizeof(dst));
		log_debug("[?] %s still in use when ePtracer stopped", dst);
		res->busy++;
	}

	if (conn_reset_nl >= 0) {
		close(conn_reset_nl);
		conn_reset_nl = -1;
	}
	free(conn_reset_conns.items);
	conn_reset_conns.items = NULL;
	conn_reset_conns.len = conn_reset_conns.cap = 0;
}
