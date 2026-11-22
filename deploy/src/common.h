#ifndef SCHOOL_COMMON_H
#define SCHOOL_COMMON_H
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/syscall.h>
#include <unistd.h>

static void fatal(const char *s) { puts(s); _exit(1); }
static uint64_t rol64(uint64_t x, unsigned n) {
    n &= 63;
    return (x << n) | (x >> ((64 - n) & 63));
}
static uint64_t ror64(uint64_t x, unsigned n) { return rol64(x, 64 - n); }
static void random_bytes(void *dst, size_t n) {
    size_t done = 0;
    while (done < n) {
        ssize_t r = getrandom((char *)dst + done, n - done, 0);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) fatal("random source unavailable");
        done += (size_t)r;
    }
}
static void write_all(int fd, const void *data, size_t n) {
    while (n) {
        ssize_t r = write(fd, data, n);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) _exit(0);
        data = (const char *)data + r;
        n -= (size_t)r;
    }
}
/* A packet may arrive in arbitrarily many TCP fragments. */
static int read_line(char *dst, size_t cap) {
    size_t n = 0;
    for (;;) {
        unsigned char c;
        ssize_t r = read(0, &c, 1);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return 0;
        if (c == '\n') { dst[n] = 0; return 1; }
        if (c == '\r') continue;
        if (c == 0 || n + 1 >= cap) fatal("line too long or contains NUL");
        dst[n++] = (char)c;
    }
}
static int nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
static int decode_hex(const char *src, void *dst, size_t cap) {
    size_t len = strlen(src);
    if (len & 1 || len / 2 > cap) return -1;
    for (size_t i = 0; i < len / 2; i++) {
        int a = nibble(src[i * 2]), b = nibble(src[i * 2 + 1]);
        if (a < 0 || b < 0) return -1;
        ((unsigned char *)dst)[i] = (unsigned char)(a * 16 + b);
    }
    return (int)(len / 2);
}
static int decimal(const char *s, unsigned *out) {
    if (!s || !*s) return 0;
    unsigned n = 0;
    for (; *s; s++) {
        if (*s < '0' || *s > '9' || n > 100000) return 0;
        n = n * 10 + (unsigned)(*s - '0');
    }
    *out = n;
    return 1;
}
static void initialize_io(void) {
    setvbuf(stdin, NULL, _IONBF, 0);
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);
    alarm(90);
}

#define PERMIT(n) BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (n), 0, 1), \
                  BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)
static void sandbox(void) {
    struct sock_filter insns[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        PERMIT(__NR_read), PERMIT(__NR_write), PERMIT(__NR_close),
        PERMIT(__NR_openat), PERMIT(__NR_fstat), PERMIT(__NR_newfstatat),
        PERMIT(__NR_lseek), PERMIT(__NR_rt_sigreturn),
        PERMIT(__NR_exit), PERMIT(__NR_exit_group),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS)
    };
    struct sock_fprog prog = { .len = sizeof(insns) / sizeof(insns[0]), .filter = insns };
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) ||
        prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog)) fatal("sandbox failed");
}
#endif
