/* Link only into the synthetic GCC coverage binary, NEVER the artifact. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

void __gcov_dump(void);
static bool fault(const char *name)
{
    const char *selected = getenv("HOTPOT_TEST_FAULT");
    return selected && !strcmp(selected, name);
}

extern int __real_execve(const char *, char *const[], char *const[]);
int __wrap_execve(const char *path, char *const argv[], char *const env[])
{
    __gcov_dump(); /* Child will exec instead of running coverage atexit. */
    if (fault("execve")) {
        errno = ENOENT;
        return -1;
    }
    /* Never execute actual firewall tools in the tests, even for valid argv. */
    if (strncmp(path, "/sbin/", 6) == 0) {
        char *const fixture[] = {"/bin/sh", "-c", "printf synthetic", NULL};
        return __real_execve("/bin/sh", fixture, env);
    }
    return __real_execve(path, argv, env);
}

extern void __real__exit(int) __attribute__((noreturn));
void __wrap__exit(int status)
{
    __gcov_dump();
    __real__exit(status);
}

extern int __real_memfd_create(const char *, unsigned);
int __wrap_memfd_create(const char *name, unsigned flags)
{
    if (fault("memfd_create")) {
        errno = ENOSYS;
        return -1;
    }
    return __real_memfd_create(name, flags);
}

extern pid_t __real_fork(void);
pid_t __wrap_fork(void)
{
    if (fault("fork")) {
        errno = EAGAIN;
        return -1;
    }
    return __real_fork();
}

extern int __real_setpgid(pid_t, pid_t);
int __wrap_setpgid(pid_t pid, pid_t pgid)
{
    if (fault("setpgid")) {
        errno = EPERM;
        return -1;
    }
    return __real_setpgid(pid, pgid);
}

extern int __real_setrlimit(__rlimit_resource_t, const struct rlimit *);
int __wrap_setrlimit(__rlimit_resource_t resource, const struct rlimit *limit)
{
    if (fault("setrlimit")) {
        errno = EPERM;
        return -1;
    }
    return __real_setrlimit(resource, limit);
}

extern int __real_sigaction(int, const struct sigaction *, struct sigaction *);
int __wrap_sigaction(int sig, const struct sigaction *action, struct sigaction *old)
{
    if (fault("sigaction") || (fault("sigchld") && sig == SIGCHLD)) {
        errno = EINVAL;
        return -1;
    }
    return __real_sigaction(sig, action, old);
}

extern int __real_clock_gettime(clockid_t, struct timespec *);
int __wrap_clock_gettime(clockid_t clock, struct timespec *now)
{
    if (fault("clock_gettime")) {
        errno = EINVAL;
        return -1;
    }
    return __real_clock_gettime(clock, now);
}

extern int __real_waitid(idtype_t, id_t, siginfo_t *, int);
int __wrap_waitid(idtype_t type, id_t id, siginfo_t *info, int options)
{
    if (fault("waitid")) {
        /* Actually reap before reporting no ownership. No leaked child. */
        int status;
        (void)waitpid((pid_t)id, &status, 0);
        errno = ECHILD;
        return -1;
    }
    return __real_waitid(type, id, info, options);
}

extern ssize_t __real_pread(int, void *, size_t, off_t);
ssize_t __wrap_pread(int fd, void *buf, size_t size, off_t offset)
{
    if (fault("pread")) {
        errno = EIO;
        return -1;
    }
    return __real_pread(fd, buf, size, offset);
}

extern size_t __real_fwrite(const void *, size_t, size_t, FILE *);
size_t __wrap_fwrite(const void *data, size_t size, size_t count, FILE *stream)
{
    if (fault("fwrite"))
        return 0;
    return __real_fwrite(data, size, count, stream);
}
