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
   through kernel pipes (one per direction) without touching userspace.
   Intended to be called inside ev/do-thread so a real OS thread blocks
   while the event loop keeps running. `timeout` is seconds of inactivity
   before giving up (nil or 0 = wait forever). Returns when both
   directions end. */
static Janet cfun_relay(int32_t argc, Janet *argv) {
    janet_arity(argc, 2, 3);
    JanetStream *in = janet_getabstract(argv, 0, &janet_stream_type);
    JanetStream *out = janet_getabstract(argv, 1, &janet_stream_type);
    int timeout_ms = -1;
    if (argc >= 3 && !janet_checktype(argv[2], JANET_NIL)) {
        double t = janet_getnumber(argv, 2) * 1000;
        timeout_ms = t > 0 ? (int)t : -1; /* 0 means wait forever */
    }

    int sfds[2] = { (int) in->handle, (int) out->handle };
    int pfd[2][2], i;
    if (pipe(pfd[0])) janet_panic("pipe failed");
    if (pipe(pfd[1])) {
        close(pfd[0][0]);
        close(pfd[0][1]);
        janet_panic("pipe failed");
    }
    fcntl(pfd[0][0], F_SETPIPE_SZ, CHUNK); /* best effort; stays 64K if denied */
    fcntl(pfd[1][0], F_SETPIPE_SZ, CHUNK);

    /* SPLICE_F_NONBLOCK only keeps splice() from waiting on the pipes;
       with the sockets in blocking mode a congested destination would
       still park the thread inside the kernel until the send buffer
       drains, stalling both directions and bypassing the inactivity
       timeout. Run the relay with both sockets non-blocking so that
       poll() alone decides when to wait. */
    int fl[2] = { fcntl(sfds[0], F_GETFL), fcntl(sfds[1], F_GETFL) };
    if (fl[0] < 0 || fl[1] < 0
        || fcntl(sfds[0], F_SETFL, fl[0] | O_NONBLOCK) < 0
        || fcntl(sfds[1], F_SETFL, fl[1] | O_NONBLOCK) < 0) {
        close(pfd[0][0]);
        close(pfd[0][1]);
        close(pfd[1][0]);
        close(pfd[1][1]);
        janet_panic("fcntl failed");
    }

    int dead[2] = {0, 0}, flushed[2] = {0, 0}, full[2] = {0, 0};
    size_t pending[2] = {0, 0};
    while (!(dead[0] && pending[0] == 0 && dead[1] && pending[1] == 0)) {
        /* fds[0] is `in`, fds[1] is `out`. direction 0 is in->out
           (pipe 0), direction 1 is out->in (pipe 1). a direction asks
           for POLLIN on its source while its pipe has room, and for
           POLLOUT on its destination while the pipe holds undelivered
           data. pipe capacity is bounded by a fixed number of buffer
           slots, not bytes: small fills can exhaust the slots at far
           less than CHUNK bytes pending. full[i] latches that case so
           we stop polling the source until the pipe drains completely
           instead of spinning on EAGAIN. an fd with no events is
           dropped from the poll set (fd = -1): POLLERR/POLLHUP/POLLNVAL
           are reported unconditionally and would wake poll() instantly
           on every iteration, spinning at 100% cpu. */
        struct pollfd fds[2] = {
            { .fd = sfds[0] },
            { .fd = sfds[1] },
        };
        if (!dead[0] && !full[0] && pending[0] < CHUNK) fds[0].events |= POLLIN;
        if (pending[0])                               fds[1].events |= POLLOUT;
        if (!dead[1] && !full[1] && pending[1] < CHUNK) fds[1].events |= POLLIN;
        if (pending[1])                               fds[0].events |= POLLOUT;
        if (!fds[0].events) fds[0].fd = -1;
        if (!fds[1].events) fds[1].fd = -1;
        if (poll(fds, 2, timeout_ms) <= 0) break; /* inactivity or error */
        /* an fd that reports only error conditions gives us nothing to
           consume, so poll() would return instantly every iteration */
        if ((fds[0].revents && !(fds[0].revents & (POLLIN | POLLOUT)))
            || (fds[1].revents && !(fds[1].revents & (POLLIN | POLLOUT))))
            break;
        for (i = 0; i < 2; i++) {
            int src = sfds[i], dst = sfds[1 - i];
            ssize_t n;
            if (!dead[i] && !full[i] && pending[i] < CHUNK
                && (fds[i].revents & POLLIN)) {
                do {
                    n = splice(src, NULL, pfd[i][1], NULL,
                               CHUNK - pending[i],
                               SPLICE_F_MOVE | SPLICE_F_NONBLOCK);
                } while (n < 0 && errno == EINTR);
                if (n > 0) {
                    pending[i] += (size_t) n;
                } else if (n == 0 || errno != EAGAIN) {
                    /* half-close (or a read error, treated like one):
                       stop reading src, flush the pipe below, then
                       propagate EOF; keep relaying the other direction
                       until it too ends */
                    dead[i] = 1;
                } else if (pending[i]) {
                    /* EAGAIN while data is pending: the pipe ring ran
                       out of buffer slots. wait for a full drain, which
                       frees every slot, before reading again. */
                    full[i] = 1;
                } /* EAGAIN with empty pipe: raced; repoll */
            }
            if (pending[i] && (fds[1 - i].revents & POLLOUT)) {
                ssize_t m;
                do {
                    m = splice(pfd[i][0], NULL, dst, NULL,
                               pending[i],
                               SPLICE_F_MOVE | SPLICE_F_NONBLOCK);
                } while (m < 0 && errno == EINTR);
                if (m < 0 && errno == EAGAIN) continue;
                if (m <= 0) goto done;
                pending[i] -= (size_t) m;
                if (pending[i] == 0)
                    full[i] = 0;
            }
            if (dead[i] && pending[i] == 0 && !flushed[i]) {
                shutdown(dst, SHUT_WR);
                flushed[i] = 1;
            }
        }
    }
done:
    fcntl(sfds[0], F_SETFL, fl[0]);
    fcntl(sfds[1], F_SETFL, fl[1]);
    close(pfd[0][0]);
    close(pfd[0][1]);
    close(pfd[1][0]);
    close(pfd[1][1]);
    return janet_wrap_nil();
}

static const JanetReg cfuns[] = {
    {"relay", cfun_relay, "blocking bidirectional splice relay"},
    {NULL, NULL, NULL}
};

JANET_MODULE_ENTRY(JanetTable *env) {
    janet_cfuns(env, "z", cfuns);
}
