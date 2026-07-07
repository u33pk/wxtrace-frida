#include "wxtrace_format.h"

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>

/*
 * Minimal test runner: produces a known sequence of basic blocks so that
 * wxtrace-analyzer can verify the file format. This binary is linked with
 * agent.so; the agent's constructor starts tracing automatically.
 */

static int __attribute__((noinline)) add_one(int x)
{
    return x + 1;
}

static int __attribute__((noinline)) add_two(int x)
{
    return x + 2;
}

static int __attribute__((noinline)) fib(int n)
{
    if (n < 2)
        return n;
    return fib(n - 1) + fib(n - 2);
}

int main(int argc, char *argv[])
{
    (void) argc;
    (void) argv;

    fprintf(stderr, "[*] wxtrace-frida self-test runner started, pid=%d\n", getpid());

    /* Give the agent constructor time to initialize. */
    usleep(100 * 1000);

    volatile int sum = 0;
    for (int i = 0; i < 10; i++) {
        sum += add_one(i);
        sum += add_two(i);
    }

    sum += fib(10);

    fprintf(stderr, "[*] workload done, sum=%d, sleeping...\n", sum);

    /* Keep alive so the trace file can be pulled. */
    sleep(5);

    return 0;
}
