/* sc_bench.c - guard overhead benchmark.
 *
 * Runs an echo server twice in a child process - guard disabled, then guard
 * enabled - and measures MsgSend round-trip time from a client for N
 * messages each. Also reports the time spent inside the guard decision alone
 * (from the server's telemetry). Numbers measured on a virtual machine are
 * indicative only; report them labelled with the platform.
 *
 * Usage: sc_bench [-n messages] */
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/neutrino.h>
#include <sys/syspage.h>
#include <sys/wait.h>
#include "sc_common.h"
#include "sc_guard.h"

static void echo(void *ctx, const struct _msg_info *info, const sc_msg_t *m, sc_reply_t *r)
{
    (void)ctx; (void)info;
    r->v[0] = m->v[0];
}

static int cmp_u64(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static double cycles_to_ns(uint64_t c)
{
    return (double)c * 1e9 / (double)SYSPAGE_ENTRY(qtime)->cycles_per_sec;
}

static int run(int guard_on, unsigned n, uint64_t *samples)
{
    pid_t child = fork();
    if (child == -1)
        return -1;
    if (child == 0) {
        sc_server_t srv;
        if (sc_server_init(&srv, SC_NODE_BENCH) != 0)
            _exit(1);
        srv.guard_enabled = guard_on;
        sc_server_run(&srv, echo, NULL);
        _exit(1);
    }

    int coid = sc_connect(SC_NODE_BENCH, 3000), rc = 0;
    if (coid == -1) {
        rc = -1;
        goto out;
    }
    for (unsigned i = 0; i < 1000; i++)                     /* warm-up */
        sc_send(coid, SC_MSG_BENCH_ECHO, NULL, NULL);
    for (unsigned i = 0; i < n; i++) {
        uint64_t c0 = ClockCycles();
        if (sc_send(coid, SC_MSG_BENCH_ECHO, NULL, NULL) != 0) {
            rc = -1;
            break;
        }
        samples[i] = ClockCycles() - c0;
    }
    if (guard_on) {
        int fd = shm_open("/safecut_tel_sc_bench", O_RDONLY, 0);
        if (fd != -1) {
            const sc_tel_t *t = mmap(NULL, sizeof *t, PROT_READ, MAP_SHARED, fd, 0);
            close(fd);
            if (t != MAP_FAILED && t->guard_calls)
                printf("  guard decision only : mean %.0f ns over %llu calls\n",
                       cycles_to_ns(t->guard_cycles) / (double)t->guard_calls,
                       (unsigned long long)t->guard_calls);
        }
    }
    ConnectDetach(coid);
out:
    kill(child, SIGTERM);
    waitpid(child, NULL, 0);
    return rc;
}

static void report(const char *label, uint64_t *s, unsigned n)
{
    qsort(s, n, sizeof *s, cmp_u64);
    printf("  %-20s: median %.0f ns, p99 %.0f ns, max %.0f ns (n=%u)\n", label,
           cycles_to_ns(s[n / 2]), cycles_to_ns(s[(n * 99) / 100]), cycles_to_ns(s[n - 1]), n);
}

int main(int argc, char **argv)
{
    unsigned n = 20000;
    int opt;
    while ((opt = getopt(argc, argv, "n:")) != -1)
        if (opt == 'n') n = (unsigned)atoi(optarg);
    if (n < 100)
        n = 100;

    uint64_t *off = calloc(n, sizeof *off), *on = calloc(n, sizeof *on);
    if (off == NULL || on == NULL)
        return 1;
    sc_log_init(SC_NODE_BENCH);
    printf("sc_bench: MsgSend round trip, %u messages per run (platform timing is indicative)\n", n);
    if (run(0, n, off) != 0 || run(1, n, on) != 0) {
        fprintf(stderr, "sc_bench: run failed: %s\n", strerror(errno));
        return 1;
    }
    report("guard disabled", off, n);
    report("guard enabled", on, n);
    return 0;
}
