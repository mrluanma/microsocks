#define _GNU_SOURCE
#include <janet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#define CHUNK (1 << 20)

static ssize_t xsplice(int in, int out, size_t len) {
    ssize_t n;
    do {
        n = splice(in, NULL, out, NULL, len,
                   SPLICE_F_MOVE | SPLICE_F_NONBLOCK);
    } while (n < 0 && errno == EINTR);
    return n;
}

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

    struct dir {
        int src, dst;
        int pfd[2];
        size_t pending;
        int eof, flushed, full;
    } d[2] = {
        { .src = (int) in->handle,  .dst = (int) out->handle },
        { .src = (int) out->handle, .dst = (int) in->handle  },
    };
    int i;

    if (pipe(d[0].pfd)) janet_panic("pipe failed");
    if (pipe(d[1].pfd)) {
        close(d[0].pfd[0]);
        close(d[0].pfd[1]);
        janet_panic("pipe failed");
    }
    fcntl(d[0].pfd[0], F_SETPIPE_SZ, CHUNK); /* best effort; stays 64K if denied */
    fcntl(d[1].pfd[0], F_SETPIPE_SZ, CHUNK);

    /* SPLICE_F_NONBLOCK only keeps splice() from waiting on the pipes;
       with the sockets in blocking mode a congested destination would
       still park the thread inside the kernel until the send buffer
       drains, stalling both directions and bypassing the inactivity
       timeout. Run the relay with both sockets non-blocking so that
       poll() alone decides when to wait. */
    int fl[2] = { fcntl(d[0].src, F_GETFL), fcntl(d[1].src, F_GETFL) };
    if (fl[0] < 0 || fl[1] < 0
        || fcntl(d[0].src, F_SETFL, fl[0] | O_NONBLOCK) < 0
        || fcntl(d[1].src, F_SETFL, fl[1] | O_NONBLOCK) < 0) {
        if (fl[0] >= 0) fcntl(d[0].src, F_SETFL, fl[0]);
        goto fail;
    }

    while (!(d[0].eof && !d[0].pending && d[1].eof && !d[1].pending)) {
        /* a direction asks for POLLIN on its source while its pipe has
           room, and for POLLOUT on its destination while the pipe holds
           undelivered data. pipe capacity is bounded by a fixed number
           of buffer slots, not bytes: small fills can exhaust the slots
           at far less than CHUNK bytes pending, so full latches that
           and only re-arms reads after a complete drain. an fd with no
           events is dropped from the poll set: POLLERR/POLLHUP/POLLNVAL
           are reported unconditionally and would wake poll() instantly
           on every iteration, spinning at 100% cpu. */
        struct pollfd fds[2] = {0};
        for (i = 0; i < 2; i++) {
            fds[i].fd = d[i].src;
            if (!d[i].eof && !d[i].full && d[i].pending < CHUNK)
                fds[i].events |= POLLIN;
            if (d[i].pending)
                fds[1 - i].events |= POLLOUT;
        }
        for (i = 0; i < 2; i++)
            if (!fds[i].events) fds[i].fd = -1;
        if (poll(fds, 2, timeout_ms) <= 0) break; /* inactivity or error */
        /* an fd that reports only error conditions gives us nothing to
           consume, so poll() would return instantly every iteration */
        if ((fds[0].revents && !(fds[0].revents & (POLLIN | POLLOUT)))
            || (fds[1].revents && !(fds[1].revents & (POLLIN | POLLOUT))))
            break;
        for (i = 0; i < 2; i++) {
            struct dir *c = &d[i];
            if (!c->eof && !c->full && c->pending < CHUNK
                && (fds[i].revents & POLLIN)) {
                ssize_t n = xsplice(c->src, c->pfd[1],
                                    CHUNK - c->pending);
                if (n > 0) {
                    c->pending += (size_t) n;
                } else if (n == 0 || errno != EAGAIN) {
                    /* half-close (or a read error, treated like one):
                       stop reading src, flush the pipe below, then
                       propagate EOF; keep relaying the other direction
                       until it too ends */
                    c->eof = 1;
                } else if (c->pending) {
                    /* EAGAIN while data is pending: the pipe ring ran
                       out of buffer slots. wait for a full drain, which
                       frees every slot, before reading again. */
                    c->full = 1;
                } /* EAGAIN with empty pipe: raced; repoll */
            }
            if (c->pending && (fds[1 - i].revents & POLLOUT)) {
                ssize_t m = xsplice(c->pfd[0], c->dst, c->pending);
                if (m < 0 && errno == EAGAIN) continue;
                if (m <= 0) goto done;
                c->pending -= (size_t) m;
                if (!c->pending) c->full = 0;
            }
            if (c->eof && !c->pending && !c->flushed) {
                shutdown(c->dst, SHUT_WR);
                c->flushed = 1;
            }
        }
    }
done:
    fcntl(d[0].src, F_SETFL, fl[0]);
    fcntl(d[1].src, F_SETFL, fl[1]);
    for (i = 0; i < 2; i++) {
        close(d[i].pfd[0]);
        close(d[i].pfd[1]);
    }
    return janet_wrap_nil();
fail:
    for (i = 0; i < 2; i++) {
        close(d[i].pfd[0]);
        close(d[i].pfd[1]);
    }
    janet_panic("fcntl failed");
}

static const JanetReg cfuns[] = {
    {"relay", cfun_relay, "blocking bidirectional splice relay"},
    {NULL, NULL, NULL}
};

JANET_MODULE_ENTRY(JanetTable *env) {
    janet_cfuns(env, "z", cfuns);
}
