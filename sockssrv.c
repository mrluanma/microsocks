/*
   MicroSocks - multithreaded, small, efficient SOCKS5 server.

   Copyright (C) 2017 rofl0r.

   This is the successor of "rocksocks5", and it was written with
   different goals in mind:

   - prefer usage of standard libc functions over homegrown ones
   - no artificial limits
   - do not aim for minimal binary size, but for minimal source code size,
     and maximal readability, reusability, and extensibility.

   as a result of that, ipv4, dns, and ipv6 is supported out of the box
   and can use the same code, while rocksocks5 has several compile time
   defines to bring down the size of the resulting binary to extreme values
   like 10 KB static linked when only ipv4 support is enabled.

   still, if optimized for size, *this* program when static linked against musl
   libc is not even 50 KB. that's easily usable even on the cheapest routers.

*/

#ifdef _WIN32
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0501
#endif
#define WIN32_LEAN_AND_MEAN
#endif
#define _GNU_SOURCE
#include <unistd.h>
#define _POSIX_C_SOURCE 200809L
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <stdint.h>
#include <pthread.h>
#include <signal.h>
#ifndef _WIN32
#include <poll.h>
#include <arpa/inet.h>
#include <strings.h>
#ifdef __linux__
#include <fcntl.h>
#endif
#else
#include <stdarg.h>
#include <io.h>
#include <getopt.h>
#define strncasecmp _strnicmp
#ifndef SHUT_WR
#define SHUT_RD SD_RECEIVE
#define SHUT_WR SD_SEND
#define SHUT_RDWR SD_BOTH
#endif
#endif
#include <errno.h>
#include <limits.h>
#include "server.h"
#include "sblist.h"

#ifdef _WIN32
#include <windows.h>
/* WSAPoll() is only available since Vista, so we emulate poll() via
   select() which exists since Winsock 1.1, allowing the binary to run
   on Windows XP. we only ever poll a couple of fds, so there's no
   performance downside. */
#ifndef POLLIN
#define POLLIN 0x0001
#define POLLERR 0x0002
#define POLLHUP 0x0004
#define POLLNVAL 0x0008
#define POLLOUT 0x0010
struct pollfd {
	SOCKET fd;
	short events;
	short revents;
};
#endif
static int poll(struct pollfd *fds, unsigned nfds, int timeout_ms) {
	fd_set rset, eset;
	FD_ZERO(&rset);
	FD_ZERO(&eset);
	unsigned i;
	for(i = 0; i < nfds; i++) {
		fds[i].revents = 0;
		if(fds[i].fd == SOCKFD_INVALID) continue;
		if(fds[i].events & POLLIN) FD_SET(fds[i].fd, &rset);
		FD_SET(fds[i].fd, &eset);
	}
	struct timeval tv, *ptv = 0;
	if(timeout_ms >= 0) {
		tv.tv_sec = timeout_ms/1000;
		tv.tv_usec = (timeout_ms%1000)*1000;
		ptv = &tv;
	}
	int ret = select(0, &rset, 0, &eset, ptv);
	if(ret <= 0) return ret;
	for(i = 0; i < nfds; i++) {
		if(FD_ISSET(fds[i].fd, &rset)) fds[i].revents |= POLLIN;
		if(FD_ISSET(fds[i].fd, &eset)) fds[i].revents |= POLLERR;
	}
	return ret;
}
#define usleep(us) Sleep(((us)+999)/1000)

#if _WIN32_WINNT < 0x0600
/* inet_ntop() is only available since Vista; getnameinfo() with
   NI_NUMERICHOST does the same job and exists on Windows XP. */
static const char* inet_ntop(int af, const void *src, char *dst, size_t size) {
	union sockaddr_union sa;
	memset(&sa, 0, sizeof sa);
	if(af != AF_INET && af != AF_INET6) {
		WSASetLastError(WSAEAFNOSUPPORT);
		return 0;
	}
	SOCKADDR_UNION_AF(&sa) = af;
	memcpy(SOCKADDR_UNION_ADDRESS(&sa), src, af == AF_INET ? 4 : 16);
	if(getnameinfo((struct sockaddr*)&sa, SOCKADDR_UNION_LENGTH(&sa),
		dst, (DWORD)size, 0, 0, NI_NUMERICHOST))
		return 0;
	return dst;
}
#endif

static int dprintf(int fd, const char* fmt, ...) {
	va_list ap;
	char buf[1024];
	int n;
	va_start(ap, fmt);
	n = vsnprintf(buf, sizeof buf, fmt, ap);
	va_end(ap);
	if(n < 0) return n;
	if(n >= (int)sizeof buf) n = sizeof buf - 1;
	return _write(fd, buf, n);
}

static int sock_errno(void) {
	switch(WSAGetLastError()) {
		case WSAEINTR: return EINTR;
		case WSAEWOULDBLOCK: return EAGAIN;
		case WSAETIMEDOUT: return ETIMEDOUT;
		case WSAEPROTOTYPE: return EPROTOTYPE;
		case WSAEPROTONOSUPPORT: return EPROTONOSUPPORT;
		case WSAEAFNOSUPPORT: return EAFNOSUPPORT;
		case WSAECONNREFUSED: return ECONNREFUSED;
		case WSAENETDOWN: return ENETDOWN;
		case WSAENETUNREACH: return ENETUNREACH;
		case WSAEHOSTUNREACH: return EHOSTUNREACH;
		case WSAEBADF: return EBADF;
	}
	return errno;
}

static void sock_perror(const char* s) {
	dprintf(2, "%s: winsock error %d\n", s, WSAGetLastError());
}
#else
#define sock_errno() errno
#define sock_perror perror
#endif

/* timeout in microseconds on resource exhaustion to prevent excessive
   cpu usage. */
#ifndef FAILURE_TIMEOUT
#define FAILURE_TIMEOUT 64
#endif

#ifndef MAX
#define MAX(x, y) ((x) > (y) ? (x) : (y))
#define MIN(x, y) ((x) < (y) ? (x) : (y))
#endif

#ifdef PTHREAD_STACK_MIN
#define THREAD_STACK_SIZE MAX(16*1024, PTHREAD_STACK_MIN)
#else
#define THREAD_STACK_SIZE 64*1024
#endif

#if defined(__APPLE__)
#undef THREAD_STACK_SIZE
#define THREAD_STACK_SIZE 64*1024
#elif defined(__GLIBC__) || defined(__FreeBSD__) || defined(__sun__)
#undef THREAD_STACK_SIZE
#define THREAD_STACK_SIZE 32*1024
#elif defined(__OpenBSD__) && defined(__clang__)
#undef THREAD_STACK_SIZE
#define THREAD_STACK_SIZE 32*1024
#endif

static int quiet, timeout;
static const char* auth_user;
static const char* auth_pass;
static sblist* auth_ips;
static pthread_rwlock_t auth_ips_lock = PTHREAD_RWLOCK_INITIALIZER;
static const struct server* server;
static union sockaddr_union bind_addr = {.v4.sin_family = AF_UNSPEC};

enum socksstate {
	SS_1_CONNECTED,
	SS_2_NEED_AUTH, /* skipped if NO_AUTH method supported */
	SS_3_AUTHED,
};

enum authmethod {
	AM_NO_AUTH = 0,
	AM_GSSAPI = 1,
	AM_USERNAME = 2,
	AM_INVALID = 0xFF
};

enum errorcode {
	EC_SUCCESS = 0,
	EC_GENERAL_FAILURE = 1,
	EC_NOT_ALLOWED = 2,
	EC_NET_UNREACHABLE = 3,
	EC_HOST_UNREACHABLE = 4,
	EC_CONN_REFUSED = 5,
	EC_TTL_EXPIRED = 6,
	EC_COMMAND_NOT_SUPPORTED = 7,
	EC_ADDRESSTYPE_NOT_SUPPORTED = 8,
};

struct thread {
	pthread_t pt;
	struct client client;
	enum socksstate state;
	volatile int  done;
};

#ifndef CONFIG_LOG
#define CONFIG_LOG 1
#endif
#if CONFIG_LOG
/* we log to stderr because it's not using line buffering, i.e. malloc which would need
   locking when called from different threads. for the same reason we use dprintf,
   which writes directly to an fd. */
#define dolog(...) do { if(!quiet) dprintf(2, __VA_ARGS__); } while(0)
#else
static void dolog(const char* fmt, ...) { }
#endif

static struct addrinfo* addr_choose(struct addrinfo* list, union sockaddr_union* bindaddr) {
	int af = SOCKADDR_UNION_AF(bindaddr);
	if(af == AF_UNSPEC) return list;
	struct addrinfo* p;
	for(p=list; p; p=p->ai_next)
		if(p->ai_family == af) return p;
	return list;
}

static intptr_t connect_target(const char* namebuf, unsigned short port, struct client *client) {
	struct addrinfo* remote;
	int af;
	/* there's no suitable errorcode in rfc1928 for dns lookup failure */
	if(resolve(namebuf, port, &remote)) return -EC_GENERAL_FAILURE;
	struct addrinfo* raddr = addr_choose(remote, &bind_addr);
	sockfd fd = socket(raddr->ai_family, SOCK_STREAM, 0);
	if(fd == SOCKFD_INVALID) {
		eval_errno:
		if(fd != SOCKFD_INVALID) sock_close(fd);
		freeaddrinfo(remote);
		switch(sock_errno()) {
			case ETIMEDOUT:
				return -EC_TTL_EXPIRED;
			case EPROTOTYPE:
			case EPROTONOSUPPORT:
			case EAFNOSUPPORT:
				return -EC_ADDRESSTYPE_NOT_SUPPORTED;
			case ECONNREFUSED:
				return -EC_CONN_REFUSED;
			case ENETDOWN:
			case ENETUNREACH:
				return -EC_NET_UNREACHABLE;
			case EHOSTUNREACH:
				return -EC_HOST_UNREACHABLE;
			case EBADF:
			default:
			sock_perror("socket/connect");
			return -EC_GENERAL_FAILURE;
		}
	}
	if(SOCKADDR_UNION_AF(&bind_addr) == raddr->ai_family &&
	   bindtoip(fd, &bind_addr) == -1)
		goto eval_errno;
	if(connect(fd, raddr->ai_addr, raddr->ai_addrlen) == -1)
		goto eval_errno;

	freeaddrinfo(remote);
	if(CONFIG_LOG) {
		char clientname[256];
		af = SOCKADDR_UNION_AF(&client->addr);
		void *ipdata = SOCKADDR_UNION_ADDRESS(&client->addr);
		inet_ntop(af, ipdata, clientname, sizeof clientname);
		dolog("client[%d] %s: connected to %s:%d\n", (int)client->fd, clientname, namebuf, port);
	}
	return fd;
}

static intptr_t connect_socks_target(unsigned char *buf, size_t n, struct client *client) {
	if(n < 5) return -EC_GENERAL_FAILURE;
	if(buf[0] != 5) return -EC_GENERAL_FAILURE;
	if(buf[1] != 1) return -EC_COMMAND_NOT_SUPPORTED; /* we support only CONNECT method */
	if(buf[2] != 0) return -EC_GENERAL_FAILURE; /* malformed packet */

	int af = AF_INET;
	size_t minlen = 4 + 4 + 2, l;
	char namebuf[256];

	switch(buf[3]) {
		case 4: /* ipv6 */
			af = AF_INET6;
			minlen = 4 + 2 + 16;
			/* fall through */
		case 1: /* ipv4 */
			if(n < minlen) return -EC_GENERAL_FAILURE;
			if(namebuf != inet_ntop(af, buf+4, namebuf, sizeof namebuf))
				return -EC_GENERAL_FAILURE; /* malformed or too long addr */
			break;
		case 3: /* dns name */
			l = buf[4];
			minlen = 4 + 2 + l + 1;
			if(n < 4 + 2 + l + 1) return -EC_GENERAL_FAILURE;
			memcpy(namebuf, buf+4+1, l);
			namebuf[l] = 0;
			break;
		default:
			return -EC_ADDRESSTYPE_NOT_SUPPORTED;
	}
	unsigned short port;
	port = (buf[minlen-2] << 8) | buf[minlen-1];
	return connect_target(namebuf, port, client);
}

static int is_authed(union sockaddr_union *client, union sockaddr_union *authedip) {
	int af = SOCKADDR_UNION_AF(authedip);
	if(af == SOCKADDR_UNION_AF(client)) {
		size_t cmpbytes = af == AF_INET ? 4 : 16;
		void *cmp1 = SOCKADDR_UNION_ADDRESS(client);
		void *cmp2 = SOCKADDR_UNION_ADDRESS(authedip);
		if(!memcmp(cmp1, cmp2, cmpbytes)) return 1;
	}
	return 0;
}

static int is_in_authed_list(union sockaddr_union *caddr) {
	size_t i;
	for(i=0;i<sblist_getsize(auth_ips);i++)
		if(is_authed(caddr, sblist_get(auth_ips, i)))
			return 1;
	return 0;
}

static void add_auth_ip(union sockaddr_union *caddr) {
	sblist_add(auth_ips, caddr);
}

static enum authmethod check_auth_method(unsigned char *buf, size_t n, struct client*client) {
	if(buf[0] != 5) return AM_INVALID;
	size_t idx = 1;
	if(idx >= n ) return AM_INVALID;
	int n_methods = buf[idx];
	idx++;
	while(idx < n && n_methods > 0) {
		if(buf[idx] == AM_NO_AUTH) {
			if(!auth_user) return AM_NO_AUTH;
			else if(auth_ips) {
				int authed = 0;
				if(pthread_rwlock_rdlock(&auth_ips_lock) == 0) {
					authed = is_in_authed_list(&client->addr);
					pthread_rwlock_unlock(&auth_ips_lock);
				}
				if(authed) return AM_NO_AUTH;
			}
		} else if(buf[idx] == AM_USERNAME) {
			if(auth_user) return AM_USERNAME;
		}
		idx++;
		n_methods--;
	}
	return AM_INVALID;
}

static void send_auth_response(sockfd fd, int version, enum authmethod meth) {
	unsigned char buf[2];
	buf[0] = version;
	buf[1] = meth;
	sock_write(fd, buf, 2);
}

static void send_error(sockfd fd, enum errorcode ec) {
	/* position 4 contains ATYP, the address type, which is the same as used in the connect
	   request. we're lazy and return always IPV4 address type in errors. */
	char buf[10] = { 5, ec, 0, 1 /*AT_IPV4*/, 0,0,0,0, 0,0 };
	sock_write(fd, buf, 10);
}

#ifdef __linux__
#ifndef SPLICE_BUFSZ
#define SPLICE_BUFSZ (1 << 18)
#endif
/* zero-copy relay: splice() moves data between the sockets through kernel
   pipes (one per direction) without touching userspace.
   SPLICE_F_NONBLOCK only keeps splice() from waiting on the pipes; with
   the sockets in blocking mode a congested destination would still park
   the thread inside the kernel until the send buffer drains, stalling
   both directions and bypassing the inactivity timeout. so the relay
   runs with both sockets non-blocking and lets poll() alone decide when
   to wait: reads are gated on pipe space, writes on POLLOUT. */
static int copyloop_splice(sockfd fd1, sockfd fd2) {
	int pfd[2][2], i;
	if(pipe(pfd[0]) < 0) return -1;
	if(pipe(pfd[1]) < 0) {
		close(pfd[0][0]);
		close(pfd[0][1]);
		return -1;
	}
	fcntl(pfd[0][0], F_SETPIPE_SZ, SPLICE_BUFSZ);
	fcntl(pfd[1][0], F_SETPIPE_SZ, SPLICE_BUFSZ);
	sockfd sfds[2] = {fd1, fd2};
	int fl[2] = { fcntl(fd1, F_GETFL), fcntl(fd2, F_GETFL) };
	if(fl[0] < 0 || fl[1] < 0
	   || fcntl(fd1, F_SETFL, fl[0] | O_NONBLOCK) < 0
	   || fcntl(fd2, F_SETFL, fl[1] | O_NONBLOCK) < 0)
		goto fail;
	int dead[2] = {0, 0}, flushed[2] = {0, 0}, full[2] = {0, 0};
	size_t pending[2] = {0, 0};
	while(!(dead[0] && pending[0] == 0 && dead[1] && pending[1] == 0)) {
		/* fds[0] is fd1, fds[1] is fd2. direction 0 is fd1->fd2 (pipe 0),
		   direction 1 is fd2->fd1 (pipe 1). a direction asks for POLLIN
		   on its source while its pipe has room, and for POLLOUT on its
		   destination while the pipe holds undelivered data. pipe
		   capacity is bounded by a fixed number of buffer slots, not
		   bytes: small fills can exhaust the slots at far less than
		   SPLICE_BUFSZ bytes pending. full[i] latches that case so we
		   stop polling the source until the pipe drains completely
		   instead of spinning on EAGAIN. an fd with no events is
		   dropped from the poll set (fd = SOCKFD_INVALID) because
		   POLLERR/POLLHUP/POLLNVAL are reported unconditionally and
		   would make poll() return instantly, spinning at 100% cpu. */
		struct pollfd fds[2] = {
			[0] = {.fd = fd1},
			[1] = {.fd = fd2},
		};
		if(!dead[0] && !full[0] && pending[0] < SPLICE_BUFSZ) fds[0].events |= POLLIN;
		if(pending[0])                                      fds[1].events |= POLLOUT;
		if(!dead[1] && !full[1] && pending[1] < SPLICE_BUFSZ) fds[1].events |= POLLIN;
		if(pending[1])                                      fds[0].events |= POLLOUT;
		if(!fds[0].events) fds[0].fd = SOCKFD_INVALID;
		if(!fds[1].events) fds[1].fd = SOCKFD_INVALID;
		switch(poll(fds, 2, timeout ? timeout*1000 : -1)) {
			case 0:
				goto done;
			case -1:
				if(sock_errno() == EINTR || sock_errno() == EAGAIN) continue;
				else goto done;
		}
		/* an fd that reports only error conditions gives us nothing to
		   consume, so poll() would return instantly every iteration */
		if((fds[0].revents && !(fds[0].revents & (POLLIN|POLLOUT)))
		   || (fds[1].revents && !(fds[1].revents & (POLLIN|POLLOUT))))
			goto done;
		for(i = 0; i < 2; i++) {
			sockfd infd = sfds[i], outfd = sfds[1-i];
			ssize_t n;
			if(!dead[i] && !full[i] && pending[i] < SPLICE_BUFSZ
			   && (fds[i].revents & POLLIN)) {
				do {
					n = splice(infd, NULL, pfd[i][1], NULL,
					           SPLICE_BUFSZ - pending[i],
					           SPLICE_F_MOVE | SPLICE_F_NONBLOCK);
				} while(n < 0 && errno == EINTR);
				if(n < 0 && (errno == ENOSYS || errno == EINVAL
				             || errno == EPERM || errno == EOPNOTSUPP)) {
					if(pending[0] == 0 && pending[1] == 0)
						goto unsupported;
					goto done;
				}
				if(n > 0) {
					pending[i] += (size_t) n;
				} else if(n == 0 || errno != EAGAIN) {
					/* half-close (or a read error, treated like one):
					   stop reading src, flush the pipe below, then
					   propagate EOF; keep relaying the other
					   direction until it too ends */
					dead[i] = 1;
				} else if(pending[i]) {
					/* EAGAIN while data is pending: the pipe ring
					   ran out of buffer slots. wait for a full
					   drain, which frees every slot, before
					   reading again. */
					full[i] = 1;
				} /* EAGAIN with empty pipe: raced; repoll */
			}
			if(pending[i] && (fds[1-i].revents & POLLOUT)) {
				ssize_t m;
				do {
					m = splice(pfd[i][0], NULL, outfd, NULL,
					           pending[i],
					           SPLICE_F_MOVE | SPLICE_F_NONBLOCK);
				} while(m < 0 && errno == EINTR);
				if(m < 0 && errno == EAGAIN) continue;
				if(m <= 0) goto done;
				pending[i] -= (size_t) m;
				if(pending[i] == 0)
					full[i] = 0;
			}
			if(dead[i] && pending[i] == 0 && !flushed[i]) {
				shutdown(outfd, SHUT_WR);
				flushed[i] = 1;
			}
		}
	}
done:
	fcntl(fd1, F_SETFL, fl[0]);
	fcntl(fd2, F_SETFL, fl[1]);
	close(pfd[0][0]);
	close(pfd[0][1]);
	close(pfd[1][0]);
	close(pfd[1][1]);
	return 0;
unsupported:
	fcntl(fd1, F_SETFL, fl[0]);
	fcntl(fd2, F_SETFL, fl[1]);
fail:
	close(pfd[0][0]);
	close(pfd[0][1]);
	close(pfd[1][0]);
	close(pfd[1][1]);
	return -1;
}
#endif

static void copyloop(sockfd fd1, sockfd fd2) {
	sockfd sfds[2] = {fd1, fd2};
	struct pollfd fds[2] = {
		[0] = {.fd = fd1, .events = POLLIN},
		[1] = {.fd = fd2, .events = POLLIN},
	};
	int dead[2] = {0, 0};

	while(!(dead[0] && dead[1])) {
		switch(poll(fds, 2, timeout ? timeout*1000 : -1)) {
			case 0:
				return;
			case -1:
				if(sock_errno() == EINTR || sock_errno() == EAGAIN) continue;
				else sock_perror("poll");
				return;
		}
		int i;
		for(i = 0; i < 2; i++) {
			if(dead[i] || !(fds[i].revents & (POLLIN|POLLERR|POLLHUP|POLLNVAL))) continue;
			sockfd infd = sfds[i], outfd = sfds[1-i];
			/* since the biggest stack consumer in the entire code is
			   libc's getaddrinfo(), we can safely use at least half the
			   available stacksize to improve throughput. */
			char buf[MIN(16*1024, THREAD_STACK_SIZE/2)];
			ssize_t sent = 0, n = sock_read(infd, buf, sizeof buf);
			if(n <= 0) {
				/* half-close: propagate EOF to the peer but keep
				   relaying the other direction until it too ends. the
				   fd is dropped from the poll set because POLLERR/
				   POLLHUP/POLLNVAL are reported unconditionally and
				   would make poll() return instantly, spinning at
				   100% cpu. */
				dead[i] = 1;
				fds[i].fd = SOCKFD_INVALID;
				shutdown(outfd, SHUT_WR);
				continue;
			}
			while(sent < n) {
				ssize_t m = sock_write(outfd, buf+sent, n-sent);
				if(m < 0) return;
				sent += m;
			}
			break;
		}
	}
}

static enum errorcode check_credentials(unsigned char* buf, size_t n) {
	if(n < 5) return EC_GENERAL_FAILURE;
	if(buf[0] != 1) return EC_GENERAL_FAILURE;
	unsigned ulen, plen;
	ulen=buf[1];
	if(n < 2 + ulen + 2) return EC_GENERAL_FAILURE;
	plen=buf[2+ulen];
	if(n < 2 + ulen + 1 + plen) return EC_GENERAL_FAILURE;
	char user[256], pass[256];
	memcpy(user, buf+2, ulen);
	memcpy(pass, buf+2+ulen+1, plen);
	user[ulen] = 0;
	pass[plen] = 0;
	if(!strcmp(user, auth_user) && !strcmp(pass, auth_pass)) return EC_SUCCESS;
	return EC_NOT_ALLOWED;
}

static int b64val(int c) {
	if(c >= 'A' && c <= 'Z') return c - 'A';
	if(c >= 'a' && c <= 'z') return c - 'a' + 26;
	if(c >= '0' && c <= '9') return c - '0' + 52;
	if(c == '+') return 62;
	if(c == '/') return 63;
	return -1;
}

static void b64decode(const char *in, char *out, size_t outcap) {
	unsigned v = 0;
	int bits = 0;
	size_t o = 0;
	for(; *in && *in != '='; in++) {
		int d = b64val((unsigned char)*in);
		if(d < 0) continue;
		v = (v << 6) | d;
		if((bits += 6) >= 8) {
			bits -= 8;
			if(o + 1 >= outcap) break;
			out[o++] = (v >> bits) & 0xff;
		}
	}
	out[o] = 0;
}

static char* find_hdr(char *hay, const char *needle) {
	size_t nl = strlen(needle);
	while(hay && *hay) {
		if(!strncasecmp(hay, needle, nl)) return hay;
		if((hay = strstr(hay, "\r\n"))) hay += 2;
	}
	return 0;
}

/* returns 0 if s is not a decimal number in the range 1-65535 */
static unsigned parse_port(const char *s) {
	unsigned port = 0;
	if(!*s) return 0;
	for(; *s; s++)
		if(*s < '0' || *s > '9' || (port = port*10 + (*s - '0')) > 65535) return 0;
	return port;
}

static sockfd http_handshake(struct thread *t, unsigned char *buf, size_t n) {
	size_t i, cap = 16384;
	char *h = malloc(cap + 1), *target, *headers, *p;
	unsigned port = 0;
	intptr_t ret = SOCKFD_INVALID;
	if(!h) return SOCKFD_INVALID;
	memcpy(h, buf, n);
	/* read until the request headers are complete */
	while(1) {
		if(memcmp(h, "CONNECT ", MIN(n, 8))) {
			static const char r405[] = "HTTP/1.1 405 Method Not Allowed\r\n"
				"Allow: CONNECT\r\nContent-Length: 0\r\n\r\n";
			sock_write(t->client.fd, r405, sizeof r405 - 1);
			goto out;
		}
		for(i = 0; i + 4 <= n; i++)
			if(!memcmp(h+i, "\r\n\r\n", 4)) break;
		if(i + 4 <= n) break;
		if(n == cap) {
			static const char r431[] = "HTTP/1.1 431 Request Header Fields Too Large\r\n"
				"Content-Length: 0\r\n\r\n";
			sock_write(t->client.fd, r431, sizeof r431 - 1);
			goto out;
		}
		ssize_t r = sock_read(t->client.fd, h+n, cap-n);
		if(r <= 0) goto out;
		n += r;
	}
	h[n] = 0;
	headers = strstr(h+8, "\r\n");
	if(!headers) goto badreq;
	headers += 2;
	target = h+8;
	p = memchr(target, ' ', headers-2-target);
	if(!p || strncmp(p+1, "HTTP/", 5)) goto badreq;
	*p = 0;
	if(*target == '[') {
		p = strchr(++target, ']');
		if(!p || p[1] != ':') goto badreq;
		*p = 0;
		port = parse_port(p+2);
	} else if((p = strrchr(target, ':'))) {
		*p = 0;
		port = parse_port(p+1);
	}
	if(!*target || strlen(target) > 255 || !port) goto badreq;
	h[i+2] = 0; /* end of headers, so lookups don't run into the payload */
	if(auth_user) {
		int authed = 0;
		if(auth_ips && !pthread_rwlock_rdlock(&auth_ips_lock)) {
			authed = is_in_authed_list(&t->client.addr);
			pthread_rwlock_unlock(&auth_ips_lock);
		}
		if(!authed) {
			char *a = find_hdr(headers, "Proxy-Authorization:");
			if(a) {
				a += 20;
				while(*a == ' ' || *a == '\t') a++;
				if(!strncasecmp(a, "Basic ", 6)) {
					size_t ul = strlen(auth_user);
					a += 6;
					a[strcspn(a, " \t\r\n")] = 0;
					/* decode in place, the output is never longer than the input */
					b64decode(a, a, strlen(a) + 1);
					authed = !strncmp(a, auth_user, ul) && a[ul] == ':' && !strcmp(a+ul+1, auth_pass);
				}
			}
			if(!authed) {
				static const char r407[] = "HTTP/1.1 407 Proxy Authentication Required\r\n"
					"Proxy-Authenticate: Basic realm=\"microsocks\"\r\nContent-Length: 0\r\n\r\n";
				sock_write(t->client.fd, r407, sizeof r407 - 1);
				goto out;
			}
			if(auth_ips && !pthread_rwlock_wrlock(&auth_ips_lock)) {
				if(!is_in_authed_list(&t->client.addr))
					add_auth_ip(&t->client.addr);
				pthread_rwlock_unlock(&auth_ips_lock);
			}
		}
	}
	ret = connect_target(target, port, &t->client);
	if(ret < 0) {
		static const char r502[] = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n";
		sock_write(t->client.fd, r502, sizeof r502 - 1);
		ret = SOCKFD_INVALID;
	} else {
		static const char r200[] = "HTTP/1.1 200 Connection Established\r\n\r\n";
		sock_write(t->client.fd, r200, sizeof r200 - 1);
		/* forward data the client already sent past the headers */
		for(i += 4; i < n;) {
			ssize_t m = sock_write((sockfd)ret, h+i, n-i);
			if(m <= 0) { sock_close((sockfd)ret); ret = SOCKFD_INVALID; break; }
			i += m;
		}
	}
	goto out;
	badreq: {
		static const char r400[] = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n";
		sock_write(t->client.fd, r400, sizeof r400 - 1);
	}
	out:
	free(h);
	return (sockfd) ret;
}

static sockfd handshake(struct thread *t) {
	unsigned char buf[1024];
	ssize_t n;
	intptr_t ret;
	enum authmethod am;
	t->state = SS_1_CONNECTED;
	while((n = recv(t->client.fd, (void*) buf, sizeof buf, 0)) > 0) {
		switch(t->state) {
			case SS_1_CONNECTED:
				if(buf[0] != 5) return http_handshake(t, buf, n);
				am = check_auth_method(buf, n, &t->client);
				if(am == AM_NO_AUTH) t->state = SS_3_AUTHED;
				else if (am == AM_USERNAME) t->state = SS_2_NEED_AUTH;
				send_auth_response(t->client.fd, 5, am);
				if(am == AM_INVALID) return SOCKFD_INVALID;
				break;
			case SS_2_NEED_AUTH:
				ret = check_credentials(buf, n);
				send_auth_response(t->client.fd, 1, ret);
				if(ret != EC_SUCCESS)
					return SOCKFD_INVALID;
				t->state = SS_3_AUTHED;
				if(auth_ips && !pthread_rwlock_wrlock(&auth_ips_lock)) {
					if(!is_in_authed_list(&t->client.addr))
						add_auth_ip(&t->client.addr);
					pthread_rwlock_unlock(&auth_ips_lock);
				}
				break;
			case SS_3_AUTHED:
				ret = connect_socks_target(buf, n, &t->client);
				if(ret < 0) {
					send_error(t->client.fd, (enum errorcode)(-ret));
					return SOCKFD_INVALID;
				}
				send_error(t->client.fd, EC_SUCCESS);
				return (sockfd) ret;
		}
	}
	return SOCKFD_INVALID;
}

static void* clientthread(void *data) {
	struct thread *t = data;
	sockfd remotefd = handshake(t);
	if(remotefd != SOCKFD_INVALID) {
#ifdef __linux__
		if(copyloop_splice(t->client.fd, remotefd) < 0)
#endif
			copyloop(t->client.fd, remotefd);
		sock_close(remotefd);
	}
	sock_close(t->client.fd);
	t->done = 1;
	return 0;
}

static void collect(sblist *threads) {
	size_t i;
	for(i=0;i<sblist_getsize(threads);) {
		struct thread* thread = *((struct thread**)sblist_get(threads, i));
		if(thread->done) {
			pthread_join(thread->pt, 0);
			sblist_delete(threads, i);
			free(thread);
		} else
			i++;
	}
}

static int usage(void) {
	dprintf(2,
		"MicroSocks SOCKS5 Server\n"
		"------------------------\n"
		"SOCKS5 and HTTP CONNECT clients are auto-detected on the same port.\n"
		"usage: microsocks -1 -q -t timeout -i listenip -p port -u user -P pass -b bindaddr -w ips\n"
		"all arguments are optional.\n"
		"by default listenip is 0.0.0.0 and port 1080.\n\n"
		"-q disables logging.\n"
		"-b specifies which ip outgoing connections are bound to\n"
		"-t timeout is specified in seconds, default 0.\n"
		"   if timeout is set to 0, block until the OS signals activity.\n"
		"-w allows to specify a comma-separated whitelist of ip addresses,\n"
		"   that may use the proxy without user/pass authentication.\n"
		"   e.g. -w 127.0.0.1,192.168.1.1,::1 or just -w 10.0.0.1\n"
		"   to allow access ONLY to those ips, choose impossible to guess user/pw combo.\n"
		"-1 activates auth_once mode: once a specific ip address\n"
		"   authed successfully with user/pass, it is added to a whitelist\n"
		"   and may use the proxy without auth.\n"
		"   this is handy for programs like firefox that don't support\n"
		"   user/pass auth. for it to work you'd basically make one connection\n"
		"   with another program that supports it, and then you can use firefox too.\n"
	);
	return 1;
}

/* prevent username and password from showing up in top. */
static void zero_arg(char *s) {
	size_t i, l = strlen(s);
	for(i=0;i<l;i++) s[i] = 0;
}

int main(int argc, char** argv) {
#ifdef _WIN32
	WSADATA wsa;
	if(WSAStartup(MAKEWORD(2, 2), &wsa)) {
		fprintf(stderr, "error: WSAStartup failed\n");
		return 1;
	}
#endif
	int ch;
	const char *listenip = "0.0.0.0";
	char *p, *q;
	unsigned port = 1080;
	while((ch = getopt(argc, argv, ":1qb:t:i:p:u:P:w:")) != -1) {
		switch(ch) {
			case 'w': /* fall-through */
			case '1':
				if(!auth_ips)
					auth_ips = sblist_new(sizeof(union sockaddr_union), 8);
				if(ch == '1') break;
				p = optarg;
				while(1) {
					union sockaddr_union ca;
					if((q = strchr(p, ','))) *q = 0;
					if(resolve_sa(p, 0, &ca)) {
						dprintf(2, "error: failed to resolve %s\n", p);
						return 1;
					}
					add_auth_ip(&ca);
					if(q) *(q++) = ',', p = q;
					else break;
				}
				break;
			case 'q':
				quiet = 1;
				break;
			case 't':
				timeout = atoi(optarg);
				break;
			case 'b':
				resolve_sa(optarg, 0, &bind_addr);
				break;
			case 'u':
				auth_user = strdup(optarg);
				zero_arg(optarg);
				break;
			case 'P':
				auth_pass = strdup(optarg);
				zero_arg(optarg);
				break;
			case 'i':
				listenip = optarg;
				break;
			case 'p':
				port = atoi(optarg);
				break;
			case ':':
				dprintf(2, "error: option -%c requires an operand\n", optopt);
				/* fall through */
			case '?':
				return usage();
		}
	}
	if((auth_user && !auth_pass) || (!auth_user && auth_pass)) {
		dprintf(2, "error: user and pass must be used together\n");
		return 1;
	}
	if(auth_ips && !auth_pass) {
		dprintf(2, "error: -1/-w options must be used together with user/pass\n");
		return 1;
	}
#ifndef _WIN32
	signal(SIGPIPE, SIG_IGN);
#endif
	struct server s;
	sblist *threads = sblist_new(sizeof (struct thread*), 8);
	if(server_setup(&s, listenip, port)) {
		sock_perror("server_setup");
		return 1;
	}
	server = &s;

	while(1) {
		collect(threads);
		struct client c;
		struct thread *curr = malloc(sizeof (struct thread));
		if(!curr) goto oom;
		curr->done = 0;
		if(server_waitclient(&s, &c)) {
			dolog("failed to accept connection\n");
			free(curr);
			usleep(FAILURE_TIMEOUT);
			continue;
		}
		curr->client = c;
		if(!sblist_add(threads, &curr)) {
			sock_close(curr->client.fd);
			free(curr);
			oom:
			dolog("rejecting connection due to OOM\n");
			usleep(FAILURE_TIMEOUT); /* prevent 100% CPU usage in OOM situation */
			continue;
		}
		pthread_attr_t *a = 0, attr;
		if(pthread_attr_init(&attr) == 0) {
			a = &attr;
			pthread_attr_setstacksize(a, THREAD_STACK_SIZE);
		}
		if(pthread_create(&curr->pt, a, clientthread, curr) != 0) {
			sblist_delete(threads, sblist_getsize(threads)-1);
			sock_close(curr->client.fd);
			free(curr);
			dolog("pthread_create failed. OOM?\n");
			usleep(FAILURE_TIMEOUT);
		}
		if(a) pthread_attr_destroy(&attr);
	}
}
