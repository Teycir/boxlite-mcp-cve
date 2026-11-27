/* LD_PRELOAD host-access logger.
 *
 * Independent of the boxlite stand-in's own logs: records libc open/openat,
 * read, write and connect calls made by the MCP server process (and its
 * children) for paths matching SYSCALL_FILTER, plus TCP connects to
 * SYSCALL_PORT (default 8899).
 *
 * Build: gcc -O2 -shared -fPIC -o syscall_log.so syscall_log.c -ldl
 * Use:   LD_PRELOAD=.../syscall_log.so \
 *        SYSCALL_LOG=/path/syscall.log \
 *        SYSCALL_FILTER=fakehome,authorized_keys,loot,stolen,poc_authorized,passwd \
 *        python pocs/poc_boxlite_mcp.py
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

#define MAXFD 4096

static int log_fd = -1;
static __thread int in_log = 0;
static char *fd_path[MAXFD];

static void open_log(void) {
    const char *p = getenv("SYSCALL_LOG");
    if (!p) return;
    log_fd = (int)syscall(SYS_openat, AT_FDCWD, p,
                          O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
}

__attribute__((constructor)) static void ctor(void) { open_log(); }

static int match(const char *s) {
    if (!s) return 0;
    const char *f = getenv("SYSCALL_FILTER");
    if (!f) f = "fakehome,authorized_keys,loot,stolen,poc_authorized,passwd";
    char buf[1024];
    size_t n = strlen(f);
    if (n >= sizeof(buf)) n = sizeof(buf) - 1;
    memcpy(buf, f, n);
    buf[n] = '\0';
    for (char *t = strtok(buf, ","); t; t = strtok(NULL, ",")) {
        if (*t && strstr(s, t)) return 1;
    }
    return 0;
}

static void log_cmdline(void) {
    static pid_t logged_pid = 0;
    pid_t pid = getpid();
    if (logged_pid == pid) return;
    logged_pid = pid;
    int fd = (int)syscall(SYS_openat, AT_FDCWD, "/proc/self/cmdline", O_RDONLY, 0);
    if (fd < 0) return;
    char b[1024];
    long n = syscall(SYS_read, fd, b, sizeof(b) - 1);
    syscall(SYS_close, fd);
    if (n <= 0) return;
    for (long i = 0; i < n; i++) if (b[i] == '\0') b[i] = ' ';
    b[n] = '\0';
    char out[1200];
    int m = snprintf(out, sizeof(out), "%d cmdline=%s\n", pid, b);
    if (m > 0) syscall(SYS_write, log_fd, out, (size_t)m);
}

static void logline(const char *fmt, ...) {
    if (log_fd < 0 || in_log) return;
    log_cmdline();
    in_log = 1;
    char b[2048];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(b, sizeof(b), fmt, ap);
    va_end(ap);
    if (n > 0) {
        if (n > (int)sizeof(b)) n = (int)sizeof(b);
        syscall(SYS_write, log_fd, b, (size_t)n);
    }
    in_log = 0;
}

static void remember(int fd, const char *path) {
    if (fd < 0 || fd >= MAXFD) return;
    free(fd_path[fd]);
    fd_path[fd] = path ? strdup(path) : NULL;
}

static int do_openat(int (*real)(int, const char *, int, ...),
                     int dirfd, const char *path, int flags, mode_t mode) {
    int fd = real(dirfd, path, flags, mode);
    if (fd >= 0 && path && match(path)) {
        remember(fd, path);
        logline("%d openat path=%s flags=0x%x fd=%d\n", getpid(), path, flags, fd);
    }
    return fd;
}

int open(const char *path, int flags, ...) {
    static int (*real)(const char *, int, ...);
    if (!real) real = dlsym(RTLD_NEXT, "open");
    mode_t mode = 0;
    if (flags & (O_CREAT | O_TMPFILE)) {
        va_list ap; va_start(ap, flags); mode = (mode_t)va_arg(ap, int); va_end(ap);
    }
    int fd = real(path, flags, mode);
    if (fd >= 0 && path && match(path)) {
        remember(fd, path);
        logline("%d open path=%s flags=0x%x fd=%d\n", getpid(), path, flags, fd);
    }
    return fd;
}

int open64(const char *path, int flags, ...) {
    static int (*real)(const char *, int, ...);
    if (!real) real = dlsym(RTLD_NEXT, "open64");
    mode_t mode = 0;
    if (flags & (O_CREAT | O_TMPFILE)) {
        va_list ap; va_start(ap, flags); mode = (mode_t)va_arg(ap, int); va_end(ap);
    }
    int fd = real(path, flags, mode);
    if (fd >= 0 && path && match(path)) {
        remember(fd, path);
        logline("%d open64 path=%s flags=0x%x fd=%d\n", getpid(), path, flags, fd);
    }
    return fd;
}

int openat(int dirfd, const char *path, int flags, ...) {
    static int (*real)(int, const char *, int, ...);
    if (!real) real = dlsym(RTLD_NEXT, "openat");
    mode_t mode = 0;
    if (flags & (O_CREAT | O_TMPFILE)) {
        va_list ap; va_start(ap, flags); mode = (mode_t)va_arg(ap, int); va_end(ap);
    }
    return do_openat(real, dirfd, path, flags, mode);
}

int openat64(int dirfd, const char *path, int flags, ...) {
    static int (*real)(int, const char *, int, ...);
    if (!real) real = dlsym(RTLD_NEXT, "openat64");
    mode_t mode = 0;
    if (flags & (O_CREAT | O_TMPFILE)) {
        va_list ap; va_start(ap, flags); mode = (mode_t)va_arg(ap, int); va_end(ap);
    }
    return do_openat(real, dirfd, path, flags, mode);
}

ssize_t read(int fd, void *buf, size_t n) {
    static ssize_t (*real)(int, void *, size_t);
    if (!real) real = dlsym(RTLD_NEXT, "read");
    ssize_t r = real(fd, buf, n);
    if (r > 0 && fd >= 0 && fd < MAXFD && fd_path[fd]) {
        logline("%d read path=%s bytes=%zd\n", getpid(), fd_path[fd], r);
    }
    return r;
}

ssize_t write(int fd, const void *buf, size_t n) {
    static ssize_t (*real)(int, const void *, size_t);
    if (!real) real = dlsym(RTLD_NEXT, "write");
    ssize_t r = real(fd, buf, n);
    if (r > 0 && fd >= 0 && fd < MAXFD && fd_path[fd]) {
        logline("%d write path=%s bytes=%zd\n", getpid(), fd_path[fd], r);
    }
    return r;
}

ssize_t sendfile(int out_fd, int in_fd, off_t *offset, size_t count) {
    static ssize_t (*real)(int, int, off_t *, size_t);
    if (!real) real = dlsym(RTLD_NEXT, "sendfile");
    ssize_t r = real(out_fd, in_fd, offset, count);
    const char *in = (in_fd >= 0 && in_fd < MAXFD) ? fd_path[in_fd] : NULL;
    const char *out = (out_fd >= 0 && out_fd < MAXFD) ? fd_path[out_fd] : NULL;
    if (r > 0 && ((in && match(in)) || (out && match(out)))) {
        logline("%d sendfile in=%s out=%s bytes=%zd\n", getpid(),
                in ? in : "-", out ? out : "-", r);
    }
    return r;
}

ssize_t copy_file_range(int fd_in, loff_t *off_in, int fd_out, loff_t *off_out,
                        size_t len, unsigned int flags) {
    static ssize_t (*real)(int, loff_t *, int, loff_t *, size_t, unsigned int);
    if (!real) real = dlsym(RTLD_NEXT, "copy_file_range");
    ssize_t r = real(fd_in, off_in, fd_out, off_out, len, flags);
    const char *in = (fd_in >= 0 && fd_in < MAXFD) ? fd_path[fd_in] : NULL;
    const char *out = (fd_out >= 0 && fd_out < MAXFD) ? fd_path[fd_out] : NULL;
    if (r > 0 && ((in && match(in)) || (out && match(out)))) {
        logline("%d copy_file_range in=%s out=%s bytes=%zd\n", getpid(),
                in ? in : "-", out ? out : "-", r);
    }
    return r;
}

int close(int fd) {
    static int (*real)(int);
    if (!real) real = dlsym(RTLD_NEXT, "close");
    if (fd >= 0 && fd < MAXFD && fd_path[fd]) {
        logline("%d close path=%s\n", getpid(), fd_path[fd]);
        free(fd_path[fd]);
        fd_path[fd] = NULL;
    }
    return real(fd);
}

int connect(int fd, const struct sockaddr *addr, socklen_t len) {
    static int (*real)(int, const struct sockaddr *, socklen_t);
    if (!real) real = dlsym(RTLD_NEXT, "connect");
    int r = real(fd, addr, len);
    if (addr && addr->sa_family == AF_INET) {
        const struct sockaddr_in *in = (const struct sockaddr_in *)addr;
        char ip[64] = "?";
        inet_ntop(AF_INET, &in->sin_addr, ip, sizeof(ip));
        int port = ntohs(in->sin_port);
        const char *ps = getenv("SYSCALL_PORT");
        int want = ps ? atoi(ps) : 8899;
        if (port == want) {
            logline("%d connect dst=%s:%d ret=%d\n", getpid(), ip, port, r);
        }
    }
    return r;
}
