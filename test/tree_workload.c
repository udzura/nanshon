#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <sched.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;
static char *exe, *next_exe;
static int start_fd, tail_fd;

static void mark(const char *label)
{
    char line[128];
    /* gettid ignores its arguments, so the trace can check all six raw registers. */
    long tid = syscall(SYS_gettid, 1L, 2L, 3L, 4L, 5L, 0x123456789abcdef0UL);
    int len = snprintf(line, sizeof(line), "%s %d %ld\n", label, getpid(), tid);
    if (write(STDOUT_FILENO, line, len) != len)
        _exit(2);
}

static void await_eof(int fd)
{
    char byte;
    ssize_t n;
    do {
        n = read(fd, &byte, 1);
    } while (n < 0 && errno == EINTR);
    if (n != 0)
        _exit(3);
}

static pid_t child(void)
{
    pid_t pid = fork();
    if (pid < 0)
        _exit(4);
    return pid;
}

static void join_process(pid_t pid)
{
    int status;
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0)
        _exit(5);
}

/* The thread-group leader can exit while another thread still forks. */
static void *survive_leader(void *unused)
{
    for (int i = 0; ; i++) {
        char line[1024];
        FILE *stat = fopen("/proc/self/stat", "r");
        if (!stat || !fgets(line, sizeof(line), stat) || i == 500)
            _exit(10);
        fclose(stat);
        char *comm_end = strrchr(line, ')');
        if (comm_end && comm_end[2] == 'Z')
            break;
        usleep(10000);
    }
    mark("surviving-thread");
    pid_t pid = child();
    if (!pid) {
        mark("after-leader");
        _exit(0);
    }
    join_process(pid);
    return NULL;
}

static int mark_before_clone_returns(void *unused)
{
    mark("vfork-child");
    return 0;
}

static void *worker(void *unused)
{
    if (prctl(PR_SET_NAME, "io-worker", 0, 0, 0))
        _exit(14);
    pid_t existing = child();
    if (!existing) {
        pid_t grandchild = child();
        if (!grandchild) {
            mark("ready-existing-grandchild");
            await_eof(start_fd);
            mark("existing-grandchild");
            _exit(0);
        }
        pthread_t survivor;
        if (pthread_create(&survivor, NULL, survive_leader, NULL))
            _exit(11);
        mark("ready-existing-child");
        await_eof(start_fd);
        mark("existing-child");
        join_process(grandchild);
        syscall(SYS_exit, 0);
        _exit(12);
    }
    mark("ready-worker");
    await_eof(start_fd);
    mark("worker");

    pid_t short_child = child();
    if (!short_child) {
        mark("short");
        _exit(0);
    }
    join_process(short_child);

    /* CLONE_VFORK holds the creator in its syscall until this child exits. */
    static char stack[64 * 1024] __attribute__((aligned(16)));
    pid_t blocked = clone(mark_before_clone_returns, stack + sizeof(stack), CLONE_VFORK | SIGCHLD, NULL);
    if (blocked < 0)
        _exit(13);
    join_process(blocked);

    char *args[] = {exe, "spawned", NULL};
    pid_t spawned;
    if (posix_spawn(&spawned, exe, NULL, NULL, args, environ) != 0)
        _exit(6);
    join_process(spawned);
    join_process(existing);
    return NULL;
}

static void *replace_image(void *unused)
{
    mark("exec-thread");
    execl(next_exe, next_exe, "after-exec", (char *)NULL);
    _exit(7);
}

int main(int argc, char **argv)
{
    exe = argv[0];
    if (argc == 2) {
        mark(argv[1]);
        return 0;
    }
    start_fd = atoi(argv[1]);
    tail_fd = atoi(argv[2]);
    next_exe = argv[3];
    if (prctl(PR_SET_NAME, "root ) worker", 0, 0, 0))
        return 15;
    pthread_t thread;
    if (pthread_create(&thread, NULL, worker, NULL))
        return 8;
    await_eof(start_fd);
    mark("root");
    pthread_join(thread, NULL);

    if (!child()) {
        mark("branch");
        if (!child()) {
            await_eof(tail_fd);
            mark("grandchild");
            if (pthread_create(&thread, NULL, replace_image, NULL))
                _exit(9);
            pthread_join(thread, NULL);
        }
    }
    return 0;
}
