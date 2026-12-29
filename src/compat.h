/* SPDX-License-Identifier: MIT
 * Cross-platform OS abstraction layer (Linux POSIX + Windows Win32/Winsock2).
 * Uses pure Win32 SRWLOCK/CONDITION_VARIABLE/_beginthreadex on Windows so
 * cross-compiled binaries have ZERO third-party DLL dependencies.
 */
#ifndef IPC_COMPAT_H
#define IPC_COMPAT_H

#include <ctype.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0600
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>
#include <shellapi.h>
#include <process.h>
#include <io.h>

#ifdef interface
#undef interface
#endif

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif
#ifndef SIO_UDP_CONNRESET
#define SIO_UDP_CONNRESET _WSAIOW(IOC_VENDOR, 12)
#endif

#define IPC_PLATFORM_NAME "windows"

typedef intptr_t    ipc_sock_t;
#define IPC_INVALID_SOCK ((ipc_sock_t)-1)
#define IPC_SOCK_VALID(s) ((s) != IPC_INVALID_SOCK)
#define SOCKET_CAST SOCKET

typedef WSAPOLLFD   ipc_pollfd_t;
typedef ULONG       ipc_nfds_t;
typedef void       *ipc_lock_t;
#define IPC_INVALID_LOCK NULL

/* --- Network lifecycle & socket helpers --- */

static inline bool ipc_net_init(void)
{
    WSADATA wsa;
    return WSAStartup(MAKEWORD(2, 2), &wsa) == 0;
}

static inline void ipc_net_cleanup(void)
{
    WSACleanup();
}

static inline void ipc_close_sock(ipc_sock_t s)
{
    if (IPC_SOCK_VALID(s)) closesocket((SOCKET)s);
}

static inline int ipc_sock_errno(void)
{
    return WSAGetLastError();
}

static inline bool ipc_sock_is_wouldblock(int err)
{
    return err == WSAEWOULDBLOCK || err == WSAENOBUFS;
}

static inline bool ipc_sock_is_inprogress(int err)
{
    return err == WSAEWOULDBLOCK || err == WSAEINPROGRESS;
}

static inline bool ipc_sock_is_eintr(int err)
{
    return err == WSAEINTR;
}

static inline const char *ipc_sock_strerror(int err, char *buf, size_t sz)
{
    if (!buf || sz == 0) return "";
    DWORD n = FormatMessageA(
        FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
        NULL, (DWORD)err, 0, buf, (DWORD)sz, NULL);
    if (n == 0) {
        snprintf(buf, sz, "WSA error %d", err);
    } else {
        while (n > 0 && (buf[n - 1] == '\r' || buf[n - 1] == '\n' || buf[n - 1] == ' '))
            buf[--n] = '\0';
    }
    return buf;
}

static inline void ipc_sock_set_nonblock(ipc_sock_t s)
{
    u_long nb = 1;
    ioctlsocket((SOCKET)s, FIONBIO, &nb);
}

static inline void ipc_sock_set_blocking(ipc_sock_t s)
{
    u_long nb = 0;
    ioctlsocket((SOCKET)s, FIONBIO, &nb);
}

static inline void ipc_sock_set_nodelay(ipc_sock_t s)
{
    int one = 1;
    (void)setsockopt((SOCKET)s, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, (int)sizeof(one));
}

static inline void ipc_sock_shutdown_write(ipc_sock_t s)
{
    if (IPC_SOCK_VALID(s)) (void)shutdown((SOCKET)s, SD_SEND);
}

static inline void ipc_sock_set_cloexec(ipc_sock_t s)
{
    (void)s;
}

static inline void ipc_sock_set_timeouts(ipc_sock_t s, int rcv_ms, int snd_ms)
{
    DWORD r = (DWORD)(rcv_ms > 0 ? rcv_ms : 10000);
    DWORD w = (DWORD)(snd_ms > 0 ? snd_ms : 20000);
    setsockopt((SOCKET)s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&r, (int)sizeof(r));
    setsockopt((SOCKET)s, SOL_SOCKET, SO_SNDTIMEO, (const char *)&w, (int)sizeof(w));
}

static inline void ipc_sock_disable_udp_connreset(ipc_sock_t s)
{
    BOOL b = FALSE;
    DWORD br = 0;
    WSAIoctl((SOCKET)s, SIO_UDP_CONNRESET, &b, sizeof(b), NULL, 0, &br, NULL, NULL);
}

static inline int ipc_poll(ipc_pollfd_t *fds, ipc_nfds_t nfds, int timeout_ms)
{
    if (nfds == 0) {
        Sleep((DWORD)(timeout_ms > 0 ? timeout_ms : 1));
        return 0;
    }
    return WSAPoll(fds, nfds, timeout_ms);
}

static inline ptrdiff_t ipc_send_nosig(ipc_sock_t s, const void *buf, size_t len)
{
    return (ptrdiff_t)send((SOCKET)s, (const char *)buf, (int)len, 0);
}

static inline ptrdiff_t ipc_recv_data(ipc_sock_t s, void *buf, size_t len)
{
    return (ptrdiff_t)recv((SOCKET)s, (char *)buf, (int)len, 0);
}

static inline ptrdiff_t ipc_sendto_data(ipc_sock_t s, const void *buf, size_t len,
                                        const struct sockaddr *addr, socklen_t alen)
{
    return (ptrdiff_t)sendto((SOCKET)s, (const char *)buf, (int)len, 0, addr, (int)alen);
}

static inline ptrdiff_t ipc_recvfrom_data(ipc_sock_t s, void *buf, size_t len,
                                          struct sockaddr *addr, socklen_t *alen)
{
    int ilen = alen ? (int)(*alen) : 0;
    int r = recvfrom((SOCKET)s, (char *)buf, (int)len, 0, addr, alen ? &ilen : NULL);
    if (alen) *alen = (socklen_t)ilen;
    return (ptrdiff_t)r;
}

static inline int ipc_setsockopt(ipc_sock_t s, int level, int opt, const void *val, socklen_t len)
{
    return setsockopt((SOCKET)s, level, opt, (const char *)val, (int)len);
}

static inline int ipc_getsockopt(ipc_sock_t s, int level, int opt, void *val, socklen_t *len)
{
    int ilen = len ? (int)(*len) : 0;
    int r = getsockopt((SOCKET)s, level, opt, (char *)val, len ? &ilen : NULL);
    if (len) *len = (socklen_t)ilen;
    return r;
}

static inline void ipc_sleep_ms(unsigned int ms)
{
    Sleep((DWORD)ms);
}

/* Loopback TCP socketpair so WSAPoll can wake up on commands */
static inline bool ipc_wakeup_open(ipc_sock_t *r_out, ipc_sock_t *w_out)
{
    *r_out = IPC_INVALID_SOCK;
    *w_out = IPC_INVALID_SOCK;
    SOCKET lfd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (lfd == INVALID_SOCKET) return false;

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    if (bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(lfd, 1) != 0) {
        closesocket(lfd);
        return false;
    }
    int slen = sizeof(sa);
    if (getsockname(lfd, (struct sockaddr *)&sa, &slen) != 0) {
        closesocket(lfd);
        return false;
    }
    SOCKET cfd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (cfd == INVALID_SOCKET) {
        closesocket(lfd);
        return false;
    }
    if (connect(cfd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        closesocket(cfd);
        closesocket(lfd);
        return false;
    }
    SOCKET sfd = accept(lfd, NULL, NULL);
    closesocket(lfd);
    if (sfd == INVALID_SOCKET) {
        closesocket(cfd);
        return false;
    }
    int one = 1;
    setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof(one));
    setsockopt(sfd, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof(one));
    ipc_sock_set_nonblock((ipc_sock_t)sfd);
    ipc_sock_set_nonblock((ipc_sock_t)cfd);
    *r_out = (ipc_sock_t)sfd;
    *w_out = (ipc_sock_t)cfd;
    return true;
}

static inline void ipc_wakeup_signal(ipc_sock_t wfd)
{
    if (!IPC_SOCK_VALID(wfd)) return;
    char b = 1;
    (void)send((SOCKET)wfd, &b, 1, 0);
}

static inline void ipc_wakeup_drain(ipc_sock_t rfd)
{
    if (!IPC_SOCK_VALID(rfd)) return;
    char tmp[256];
    while (recv((SOCKET)rfd, tmp, (int)sizeof(tmp), 0) > 0) {}
}

static inline void ipc_wakeup_close(ipc_sock_t *rfd, ipc_sock_t *wfd)
{
    if (rfd && IPC_SOCK_VALID(*rfd)) { ipc_close_sock(*rfd); *rfd = IPC_INVALID_SOCK; }
    if (wfd && IPC_SOCK_VALID(*wfd)) { ipc_close_sock(*wfd); *wfd = IPC_INVALID_SOCK; }
}

/* --- Win32 SRWLOCK / CONDITION_VARIABLE / Threading (zero external DLLs) --- */

typedef SRWLOCK            ipc_mutex_t;
typedef CONDITION_VARIABLE ipc_cond_t;
typedef HANDLE             ipc_thread_t;

#define IPC_MUTEX_INITIALIZER SRWLOCK_INIT

static inline void ipc_mutex_init(ipc_mutex_t *m)    { InitializeSRWLock(m); }
static inline void ipc_mutex_destroy(ipc_mutex_t *m) { (void)m; }
static inline void ipc_mutex_lock(ipc_mutex_t *m)    { AcquireSRWLockExclusive(m); }
static inline void ipc_mutex_unlock(ipc_mutex_t *m)  { ReleaseSRWLockExclusive(m); }

static inline void ipc_cond_init(ipc_cond_t *c)      { InitializeConditionVariable(c); }
static inline void ipc_cond_destroy(ipc_cond_t *c)   { (void)c; }
static inline void ipc_cond_signal(ipc_cond_t *c)    { WakeConditionVariable(c); }
static inline void ipc_cond_broadcast(ipc_cond_t *c) { WakeAllConditionVariable(c); }

static inline void ipc_cond_wait(ipc_cond_t *c, ipc_mutex_t *m)
{
    SleepConditionVariableSRW(c, m, INFINITE, 0);
}

static inline bool ipc_cond_timedwait_ms(ipc_cond_t *c, ipc_mutex_t *m, unsigned int timeout_ms)
{
    if (SleepConditionVariableSRW(c, m, (DWORD)timeout_ms, 0)) return true;
    return GetLastError() != ERROR_TIMEOUT;
}

typedef void *(*ipc_thread_fn)(void *);

struct ipc_win_tramp {
    ipc_thread_fn fn;
    void         *arg;
};

static unsigned __stdcall ipc_win_thread_entry(void *p)
{
    struct ipc_win_tramp t = *(struct ipc_win_tramp *)p;
    free(p);
    (void)t.fn(t.arg);
    return 0;
}

static inline bool ipc_thread_create(ipc_thread_t *out, ipc_thread_fn fn, void *arg, bool detached)
{
    struct ipc_win_tramp *t = (struct ipc_win_tramp *)malloc(sizeof(*t));
    if (!t) return false;
    t->fn = fn;
    t->arg = arg;
    uintptr_t h = _beginthreadex(NULL, 256 * 1024, ipc_win_thread_entry, t, 0, NULL);
    if (h == 0) {
        free(t);
        return false;
    }
    if (detached) {
        CloseHandle((HANDLE)h);
        if (out) *out = NULL;
    } else if (out) {
        *out = (HANDLE)h;
    }
    return true;
}

static inline void ipc_thread_join(ipc_thread_t t)
{
    if (t) {
        WaitForSingleObject(t, INFINITE);
        CloseHandle(t);
    }
}

/* --- Portable string helpers missing on Windows CRT --- */

static inline void *ipc_memmem(const void *hay, size_t hlen, const void *needle, size_t nlen)
{
    if (nlen == 0) return (void *)hay;
    if (!hay || !needle || hlen < nlen) return NULL;
    const uint8_t *h = (const uint8_t *)hay;
    const uint8_t *n = (const uint8_t *)needle;
    for (size_t i = 0; i + nlen <= hlen; i++) {
        if (h[i] == n[0] && memcmp(h + i, n, nlen) == 0) return (void *)(h + i);
    }
    return NULL;
}

static inline char *ipc_strcasestr(const char *hay, const char *needle)
{
    if (!hay || !needle) return NULL;
    size_t nlen = strlen(needle);
    if (nlen == 0) return (char *)hay;
    for (const char *p = hay; *p; p++) {
        if (tolower((unsigned char)*p) == tolower((unsigned char)needle[0])) {
            size_t i = 1;
            while (i < nlen && p[i] &&
                   tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
                i++;
            }
            if (i == nlen) return (char *)p;
        }
    }
    return NULL;
}

static inline char *ipc_strndup(const char *s, size_t n)
{
    if (!s) return NULL;
    size_t len = 0;
    while (len < n && s[len]) len++;
    char *out = (char *)malloc(len + 1);
    if (!out) return NULL;
    memcpy(out, s, len);
    out[len] = '\0';
    return out;
}

static inline char *ipc_strtok_r(char *s, const char *delim, char **saveptr)
{
    return strtok_s(s, delim, saveptr);
}

#else /* POSIX / Linux */

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#ifdef __APPLE__
#define IPC_PLATFORM_NAME "macos"
#ifndef IPV6_ADD_MEMBERSHIP
#define IPV6_ADD_MEMBERSHIP IPV6_JOIN_GROUP
#endif
#else
#define IPC_PLATFORM_NAME "linux"
#endif

typedef int            ipc_sock_t;
#define IPC_INVALID_SOCK (-1)
#define IPC_SOCK_VALID(s) ((s) >= 0)
#define SOCKET_CAST int

typedef struct pollfd  ipc_pollfd_t;
typedef nfds_t         ipc_nfds_t;
typedef int            ipc_lock_t;
#define IPC_INVALID_LOCK (-1)

static inline bool ipc_net_init(void)    { return true; }
static inline void ipc_net_cleanup(void) {}

static inline void ipc_close_sock(ipc_sock_t s)
{
    if (s >= 0) close(s);
}

static inline int ipc_sock_errno(void)
{
    return errno;
}

static inline bool ipc_sock_is_wouldblock(int err)
{
    return err == EAGAIN || err == EWOULDBLOCK || err == ENOBUFS;
}

static inline bool ipc_sock_is_inprogress(int err)
{
    return err == EINPROGRESS || err == EWOULDBLOCK;
}

static inline bool ipc_sock_is_eintr(int err)
{
    return err == EINTR;
}

static inline const char *ipc_sock_strerror(int err, char *buf, size_t sz)
{
    if (!buf || sz == 0) return "";
    snprintf(buf, sz, "%s", strerror(err));
    return buf;
}

static inline void ipc_sock_set_nonblock(ipc_sock_t s)
{
    int fl = fcntl(s, F_GETFL, 0);
    if (fl >= 0) fcntl(s, F_SETFL, fl | O_NONBLOCK);
}

static inline void ipc_sock_set_blocking(ipc_sock_t s)
{
    int fl = fcntl(s, F_GETFL, 0);
    if (fl >= 0 && (fl & O_NONBLOCK)) fcntl(s, F_SETFL, fl & ~O_NONBLOCK);
}

static inline void ipc_sock_set_nodelay(ipc_sock_t s)
{
    int one = 1;
    (void)setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
}

static inline void ipc_sock_shutdown_write(ipc_sock_t s)
{
    if (s >= 0) (void)shutdown(s, SHUT_WR);
}

static inline void ipc_sock_set_cloexec(ipc_sock_t s)
{
    int fl = fcntl(s, F_GETFD, 0);
    if (fl >= 0) fcntl(s, F_SETFD, fl | FD_CLOEXEC);
}

static inline void ipc_sock_set_timeouts(ipc_sock_t s, int rcv_ms, int snd_ms)
{
    struct timeval tv_r = { .tv_sec = rcv_ms / 1000, .tv_usec = (rcv_ms % 1000) * 1000 };
    struct timeval tv_w = { .tv_sec = snd_ms / 1000, .tv_usec = (snd_ms % 1000) * 1000 };
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv_r, sizeof(tv_r));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv_w, sizeof(tv_w));
}

static inline void ipc_sock_disable_udp_connreset(ipc_sock_t s)
{
    (void)s;
}

static inline int ipc_poll(ipc_pollfd_t *fds, ipc_nfds_t nfds, int timeout_ms)
{
    return poll(fds, nfds, timeout_ms);
}

static inline ptrdiff_t ipc_send_nosig(ipc_sock_t s, const void *buf, size_t len)
{
#ifdef MSG_NOSIGNAL
    return send(s, buf, len, MSG_NOSIGNAL);
#else
    return send(s, buf, len, 0);
#endif
}

static inline ptrdiff_t ipc_recv_data(ipc_sock_t s, void *buf, size_t len)
{
    return recv(s, buf, len, 0);
}

static inline ptrdiff_t ipc_sendto_data(ipc_sock_t s, const void *buf, size_t len,
                                        const struct sockaddr *addr, socklen_t alen)
{
    return sendto(s, buf, len, 0, addr, alen);
}

static inline ptrdiff_t ipc_recvfrom_data(ipc_sock_t s, void *buf, size_t len,
                                          struct sockaddr *addr, socklen_t *alen)
{
    return recvfrom(s, buf, len, 0, addr, alen);
}

static inline int ipc_setsockopt(ipc_sock_t s, int level, int opt, const void *val, socklen_t len)
{
    return setsockopt(s, level, opt, val, len);
}

static inline int ipc_getsockopt(ipc_sock_t s, int level, int opt, void *val, socklen_t *len)
{
    return getsockopt(s, level, opt, val, len);
}

static inline void ipc_sleep_ms(unsigned int ms)
{
    usleep(ms * 1000U);
}

static inline bool ipc_wakeup_open(ipc_sock_t *r_out, ipc_sock_t *w_out)
{
    int pfd[2];
    if (pipe(pfd) != 0) return false;
    ipc_sock_set_nonblock(pfd[0]); ipc_sock_set_cloexec(pfd[0]);
    ipc_sock_set_nonblock(pfd[1]); ipc_sock_set_cloexec(pfd[1]);
    *r_out = pfd[0];
    *w_out = pfd[1];
    return true;
}

static inline void ipc_wakeup_signal(ipc_sock_t wfd)
{
    if (wfd < 0) return;
    char b = 1;
    ssize_t r = write(wfd, &b, 1);
    (void)r;
}

static inline void ipc_wakeup_drain(ipc_sock_t rfd)
{
    if (rfd < 0) return;
    char tmp[256];
    while (read(rfd, tmp, sizeof(tmp)) > 0) {}
}

static inline void ipc_wakeup_close(ipc_sock_t *rfd, ipc_sock_t *wfd)
{
    if (rfd && *rfd >= 0) { close(*rfd); *rfd = -1; }
    if (wfd && *wfd >= 0) { close(*wfd); *wfd = -1; }
}

typedef pthread_mutex_t ipc_mutex_t;
typedef pthread_cond_t  ipc_cond_t;
typedef pthread_t       ipc_thread_t;

#define IPC_MUTEX_INITIALIZER PTHREAD_MUTEX_INITIALIZER

static inline void ipc_mutex_init(ipc_mutex_t *m)    { pthread_mutex_init(m, NULL); }
static inline void ipc_mutex_destroy(ipc_mutex_t *m) { pthread_mutex_destroy(m); }
static inline void ipc_mutex_lock(ipc_mutex_t *m)    { pthread_mutex_lock(m); }
static inline void ipc_mutex_unlock(ipc_mutex_t *m)  { pthread_mutex_unlock(m); }

static inline void ipc_cond_init(ipc_cond_t *c)      { pthread_cond_init(c, NULL); }
static inline void ipc_cond_destroy(ipc_cond_t *c)   { pthread_cond_destroy(c); }
static inline void ipc_cond_signal(ipc_cond_t *c)    { pthread_cond_signal(c); }
static inline void ipc_cond_broadcast(ipc_cond_t *c) { pthread_cond_broadcast(c); }

static inline void ipc_cond_wait(ipc_cond_t *c, ipc_mutex_t *m)
{
    pthread_cond_wait(c, m);
}

static inline bool ipc_cond_timedwait_ms(ipc_cond_t *c, ipc_mutex_t *m, unsigned int timeout_ms)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += (time_t)(timeout_ms / 1000U);
    ts.tv_nsec += (long)((timeout_ms % 1000U) * 1000000L);
    if (ts.tv_nsec >= 1000000000L) {
        ts.tv_sec += 1;
        ts.tv_nsec -= 1000000000L;
    }
    return pthread_cond_timedwait(c, m, &ts) != ETIMEDOUT;
}

typedef void *(*ipc_thread_fn)(void *);

static inline bool ipc_thread_create(ipc_thread_t *out, ipc_thread_fn fn, void *arg, bool detached)
{
    pthread_t tid;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 256 * 1024);
    if (detached) pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    int rc = pthread_create(&tid, &attr, fn, arg);
    pthread_attr_destroy(&attr);
    if (rc != 0) return false;
    if (!detached && out) *out = tid;
    return true;
}

static inline void ipc_thread_join(ipc_thread_t t)
{
    pthread_join(t, NULL);
}

#define ipc_memmem     memmem
#define ipc_strcasestr strcasestr
#define ipc_strndup    strndup
#define ipc_strtok_r   strtok_r

#endif /* _WIN32 */

#endif /* IPC_COMPAT_H */
