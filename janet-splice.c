#define _GNU_SOURCE
#include <janet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#define CHUNK (1 << 20)

/* (relay in-stream out-stream &opt timeout)
   Blocking bidirectional socket->socket relay via splice(2): data moves
   through a kernel pipe without touching userspace. Intended to be called
   inside ev/do-thread so a real OS thread blocks while the event loop keeps
   running. `timeout` is seconds of inactivity before giving up (nil or 0 =
   wait forever). Returns when either direction ends. */
static Janet cfun_relay(int32_t argc, Janet *argv) {
    janet_arity(argc, 2, 3);
    JanetStream *in = janet_getabstract(argv, 0, &janet_stream_type);
    JanetStream *out = janet_getabstract(argv, 1, &janet_stream_type);
    int timeout_ms = -1;
    if (argc >= 3 && !janet_checktype(argv[2], JANET_NIL)) {
        double t = janet_getnumber(argv, 2) * 1000;
        timeout_ms = t > 0 ? (int)t : -1; /* 0 means wait forever */
    }

    int a = (int) in->handle;
    int b = (int) out->handle;
    int pfd[2];
    if (pipe(pfd)) janet_panic("pipe failed");
    fcntl(pfd[0], F_SETPIPE_SZ, CHUNK); /* best effort; stays 64K if denied */

    int dead[2] = {0, 0};
    while (!(dead[0] && dead[1])) {
        /* dead fds are dropped from the poll set (fd = -1): POLLERR, POLLHUP
           and POLLNVAL are reported unconditionally in revents, so a dead peer
           kept in the set would wake poll() instantly on every iteration and
           spin at 100% cpu. */
        struct pollfd fds[2] = {
            { .fd = dead[0] ? -1 : a, .events = POLLIN },
            { .fd = dead[1] ? -1 : b, .events = POLLIN },
        };
        if (poll(fds, 2, timeout_ms) <= 0) break; /* inactivity or error */
        for (int i = 0; i < 2; i++) {
            if (dead[i]) continue;
            if (!(fds[i].revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL))) continue;
            int src = i ? b : a, dst = i ? a : b;
            ssize_t n = splice(src, NULL, pfd[1], NULL, CHUNK,
                               SPLICE_F_MOVE | SPLICE_F_NONBLOCK);
            if (n < 0 && errno == EAGAIN) continue; /* raced; repoll */
            if (n <= 0) {
                /* half-close: stop reading src but keep relaying the
                   other direction until it too ends */
                dead[i] = 1;
                shutdown(dst, SHUT_WR);
                continue;
            }
            while (n > 0) {
                ssize_t m = splice(pfd[0], NULL, dst, NULL, (size_t) n,
                                   SPLICE_F_MOVE | SPLICE_F_NONBLOCK);
                if (m < 0 && errno == EAGAIN) {
                    /* peer send buffer full; wait for it to drain */
                    struct pollfd wf = { .fd = dst, .events = POLLOUT };
                    if (poll(&wf, 1, -1) <= 0) goto done;
                    continue;
                }
                if (m <= 0) goto done;
                n -= m;
            }
        }
    }
done:
    close(pfd[0]);
    close(pfd[1]);
    return janet_wrap_nil();
}

static const JanetReg cfuns[] = {
    {"relay", cfun_relay, "blocking bidirectional splice relay"},
    {NULL, NULL, NULL}
};

JANET_MODULE_ENTRY(JanetTable *env) {
    janet_cfuns(env, "z", cfuns);
}
