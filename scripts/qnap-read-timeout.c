/*
 * Linux-only, fixed-command read-only preflight watchdog. Build statically.
 * The child stays unreaped until all group signals are finished: its PID/PGID
 * cannot be recycled in that interval. No shell, PATH lookup, or restore input.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define MAX_OUTPUT 2000000
#define FAILED 125
#define TIMED_OUT 124

#ifdef HOTPOT_WATCHDOG_TEST
#define DEADLINE_MS 500
#define GRACE_MS 150
#else
#define DEADLINE_MS 5000
#define GRACE_MS 1000
#endif

static volatile sig_atomic_t interrupted;
static unsigned char output[MAX_OUTPUT + 1];

static void on_signal(int sig)
{
    interrupted = sig;
}

static long long monotonic_ms(void)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        return -1;
    return (long long)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

static bool valid_command(int argc, char **argv)
{
    if (argc == 3 &&
        ((!strcmp(argv[1], "/sbin/iptables") ||
          !strcmp(argv[1], "/sbin/ip6tables")) &&
         !strcmp(argv[2], "--version")))
        return true;
    if (argc == 3 && !strcmp(argv[1], "/sbin/ip6tables") &&
        !strcmp(argv[2], "-S"))
        return true;
    if (argc == 3 && !strcmp(argv[1], "/sbin/iptables-restore") &&
        !strcmp(argv[2], "--help"))
        return true;
    if (argc == 5 &&
        (!strcmp(argv[1], "/sbin/iptables-save") ||
         !strcmp(argv[1], "/sbin/ip6tables-save")) &&
        !strcmp(argv[2], "-c") && !strcmp(argv[3], "-t") &&
        !strcmp(argv[4], "filter"))
        return true;
#ifdef HOTPOT_WATCHDOG_TEST
    /* Never compiled into the production artifact. */
    if (argc == 4 && !strcmp(argv[1], "/bin/sh") &&
        !strcmp(argv[2], "-c"))
        return true;
#endif
    return false;
}

static int configure_signals(void)
{
    struct sigaction action = {0};
    action.sa_handler = on_signal;
    if (sigemptyset(&action.sa_mask) ||
        sigaction(SIGTERM, &action, NULL) ||
        sigaction(SIGINT, &action, NULL) ||
        sigaction(SIGHUP, &action, NULL))
        return -1;
    /* Don't inherit a caller's auto-reap SIGCHLD disposition. */
    action.sa_handler = SIG_DFL;
    if (sigaction(SIGCHLD, &action, NULL))
        return -1;
    action.sa_handler = SIG_IGN;
    return sigaction(SIGPIPE, &action, NULL);
}

static void child_exec(int fd, char **argv, pid_t parent)
{
    struct sigaction action = {0};
    action.sa_handler = SIG_DFL;
    if (sigemptyset(&action.sa_mask) ||
        sigaction(SIGTERM, &action, NULL) ||
        sigaction(SIGINT, &action, NULL) ||
        sigaction(SIGHUP, &action, NULL) ||
        sigaction(SIGPIPE, &action, NULL) ||
        setpgid(0, 0) ||
        prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != parent)
        _exit(FAILED);
    const struct rlimit limit = {MAX_OUTPUT + 1, MAX_OUTPUT + 1};
    int input = open("/dev/null", O_RDWR);
    if (input < 0 || setrlimit(RLIMIT_FSIZE, &limit) ||
        dup2(input, STDIN_FILENO) < 0 ||
        dup2(fd, STDOUT_FILENO) < 0 ||
        dup2(!strcmp(argv[1], "/sbin/iptables-restore") ? fd : input,
             STDERR_FILENO) < 0)
        _exit(FAILED);
    if (input > STDERR_FILENO)
        close(input);
    if (fd > STDERR_FILENO)
        close(fd);
    /* Only explicitly allowed absolute vendor paths, never a shell. */
    char *const env[] = {"PATH=/sbin:/usr/sbin:/bin:/usr/bin", "LC_ALL=C", NULL};
    execve(argv[1], argv + 1, env);
    _exit(FAILED);
}

/* Observe exit WITHOUT releasing the PID/PGID reservation. */
static int exited(pid_t child, siginfo_t *info)
{
    memset(info, 0, sizeof(*info));
    if (waitid(P_PID, (id_t)child, info, WEXITED | WNOHANG | WNOWAIT))
        return errno == EINTR ? 0 : -1;
    return info->si_pid == child;
}

static void pause_until(long long duration)
{
    long long start = monotonic_ms();
    if (start < 0)
        return;
    for (;;) {
        long long now = monotonic_ms();
        if (now < 0 || now - start >= duration)
            return;
        struct timespec delay = {0, 10000000};
        nanosleep(&delay, NULL);
    }
}

static void terminate(pid_t child, bool group, bool graceful)
{
    /* Never signal after waitpid reaps the child, even when kill fails. */
    pid_t target = group ? -child : child;
    if (graceful) {
        (void)kill(target, SIGTERM);
        pause_until(GRACE_MS);
    }
    (void)kill(target, SIGKILL);
}

static void reap_bounded(pid_t child)
{
    long long start = monotonic_ms();
    for (;;) {
        pid_t result = waitpid(child, NULL, WNOHANG);
        if (result == child || (result < 0 && errno != EINTR))
            return;
        long long now = monotonic_ms();
        if (start < 0 || now < 0 || now - start >= GRACE_MS)
            return; /* Kernel-blocked child: do not hang the caller. */
        struct timespec delay = {0, 10000000};
        nanosleep(&delay, NULL);
    }
}

static int capture(pid_t child, int fd, bool group)
{
    long long start = monotonic_ms();
    int status = FAILED;
    bool graceful = false, safe_to_signal = true;
    for (;;) {
        long long now = monotonic_ms();
        if (interrupted || start < 0 || now < 0 ||
            now - start >= DEADLINE_MS) {
            status = interrupted ? 128 + interrupted : TIMED_OUT;
            graceful = true;
            break;
        }
        siginfo_t info;
        int done = exited(child, &info);
        if (done < 0) {
            /* If the kernel cannot confirm ownership, never signal the PID. */
            safe_to_signal = false;
            break;
        }
        if (done) {
            if (info.si_code == CLD_EXITED)
                status = info.si_status;
            break;
        }
        struct timespec delay = {0, 10000000};
        nanosleep(&delay, NULL);
    }
    if (safe_to_signal) {
        terminate(child, group, graceful);
        reap_bounded(child);
    }
    /* Anonymous, size-limited output cannot hold open a caller's pipe.
     * Discard partial evidence on any supervisor failure or overflow. */
    struct stat metadata;
    if (status < 0 || status >= TIMED_OUT ||
        fstat(fd, &metadata) || metadata.st_size < 0 ||
        metadata.st_size > MAX_OUTPUT)
        return status >= TIMED_OUT ? status : FAILED;
    size_t used = (size_t)metadata.st_size;
    if (pread(fd, output, used, 0) != (ssize_t)used)
        return FAILED;
    if (used && fwrite(output, 1, used, stdout) != used)
        return FAILED;
    return fflush(stdout) ? FAILED : status;
}

int main(int argc, char **argv)
{
    bool probe = argc == 2 && !strcmp(argv[1], "--probe");
    if (!probe && (!valid_command(argc, argv) || configure_signals()))
        return FAILED;
    int fd = memfd_create("hotpot-read-only-output", MFD_CLOEXEC);
    if (fd < 0)
        return FAILED;
    if (fd <= STDERR_FILENO) {
        close(fd);
        return FAILED;
    }
    if (probe) {
        close(fd);
        puts("hotpot-qnap-read-timeout-v1");
        return 0;
    }
    pid_t parent = getpid(), child = fork();
    if (child == 0)
        child_exec(fd, argv, parent);
    if (child < 0) {
        close(fd);
        return FAILED;
    }
    /* Either side may establish the group first. Child remains unreaped. */
    bool group = setpgid(child, child) == 0 || getpgid(child) == child;
    if (!group) {
        terminate(child, false, false);
        reap_bounded(child);
        close(fd);
        return FAILED;
    }
    int status = capture(child, fd, group);
    close(fd);
    return status;
}
