#define _POSIX_C_SOURCE 200809L

#include <signal.h>
#include <stdio.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

static int fail(pid_t child)
{
    if (child > 0) {
        kill(child, SIGKILL);
        waitpid(child, 0, 0);
    }
    return 125;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fputs("usage: short_write PROGRAM [ARG ...]\n", stderr);
        return 125;
    }
    pid_t child = fork();
    if (child < 0) {
        return fail(0);
    }
    if (child == 0) {
        if (ptrace(PTRACE_TRACEME, 0, 0, 0) < 0) {
            _exit(125);
        }
        execvp(argv[1], &argv[1]);
        _exit(127);
    }

    int status;
    if (waitpid(child, &status, 0) != child || !WIFSTOPPED(status)) {
        return fail(child);
    }
    if (ptrace(PTRACE_SETOPTIONS, child, 0, PTRACE_O_TRACESYSGOOD | PTRACE_O_EXITKILL) < 0) {
        return fail(child);
    }

    int entering = 1;
    int capped = 0;
    unsigned long long requested = 0;
    for (;;) {
        if (ptrace(PTRACE_SYSCALL, child, 0, 0) < 0 || waitpid(child, &status, 0) != child) {
            return fail(child);
        }
        if (WIFEXITED(status)) {
            return WEXITSTATUS(status);
        }
        if (WIFSIGNALED(status)) {
            return 128 + WTERMSIG(status);
        }
        if (!WIFSTOPPED(status)) {
            return fail(child);
        }
        if (WSTOPSIG(status) == (SIGTRAP | 0x80)) {
            struct user_regs_struct regs;
            if (ptrace(PTRACE_GETREGS, child, 0, &regs) < 0) {
                return fail(child);
            }
            if (entering && regs.orig_rax == SYS_write && regs.rdi == 1 && regs.rdx > 96) {
                requested = regs.rdx;
                capped = 1;
                regs.rdx = 96;
                if (ptrace(PTRACE_SETREGS, child, 0, &regs) < 0) {
                    return fail(child);
                }
            } else if (!entering && capped) {
                regs.rdx = requested;
                capped = 0;
                if (ptrace(PTRACE_SETREGS, child, 0, &regs) < 0) {
                    return fail(child);
                }
            }
            entering = !entering;
        }
    }
}
