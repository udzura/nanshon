#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;
static char *exe;
static int start_fd, tail_fd;

static void mark(const char *label)
{
    char line[128];
    int len = snprintf(line, sizeof(line), "%s %d %ld\n", label, getpid(), syscall(SYS_gettid));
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

static void *worker(void *unused)
{
    pid_t existing = child();
    if (!existing) {
        pid_t grandchild = child();
        if (!grandchild) {
            mark("ready-existing-grandchild");
            await_eof(start_fd);
            mark("existing-grandchild");
            _exit(0);
        }
        mark("ready-existing-child");
        await_eof(start_fd);
        mark("existing-child");
        join_process(grandchild);
        _exit(0);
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
    execl(exe, exe, "after-exec", (char *)NULL);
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
    prctl(PR_SET_NAME, "root ) worker");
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
