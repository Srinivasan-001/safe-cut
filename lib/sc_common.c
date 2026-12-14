/* sc_common.c - logging, time, bounded sends, process lookup. */
#include <signal.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/neutrino.h>
#include <sys/stat.h>
#include <sys/dispatch.h>
#include "sc_common.h"
#include "sc_launchd.h"

static void registry_publish(sc_node_t self);

static const char *log_name = "safecut";

uint64_t sc_now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

void sc_sleep_ms(unsigned ms)
{
    struct timespec ts = { ms / 1000u, (long)(ms % 1000u) * 1000000L };
    while (nanosleep(&ts, &ts) == -1 && errno == EINTR)
        ;
}

void sc_log_init(sc_node_t self)
{
    log_name = sc_node_name(self);
    setvbuf(stdout, NULL, _IOLBF, 0);
    /* Own session, so forked helpers inherit our pid as sid. sc_launchd has
     * already made us a session leader; otherwise do it here. */
    if (getsid(0) != getpid() && setsid() == -1)
        fprintf(stderr, "warning: setsid failed (%s): helpers not attributable\n",
                strerror(errno));
    registry_publish(self);
}

void sc_log(const char *fmt, ...)
{
    uint64_t now = sc_now_ns();
    va_list ap;
    printf("[%6llu.%03llu] %s: ", (unsigned long long)(now / 1000000000ull),
           (unsigned long long)((now / 1000000ull) % 1000ull), log_name);
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    putchar('\n');
}

int sc_connect(sc_node_t server, unsigned retry_ms)
{
    uint64_t deadline = sc_now_ns() + (uint64_t)retry_ms * 1000000ull;
    for (;;) {
        int coid = name_open(sc_chan_name(server), 0);
        if (coid != -1)
            return coid;
        if (sc_now_ns() >= deadline)
            return -1;
        sc_sleep_ms(50);
    }
}

int sc_send(int coid, uint16_t type, const int32_t v[4], sc_reply_t *reply_out)
{
    static uint32_t seq;
    sc_msg_t msg;
    sc_reply_t reply;
    uint64_t timeout = SC_SEND_TIMEOUT_NS;

    memset(&msg, 0, sizeof msg);
    msg.hdr.type = type;
    msg.hdr.seq = __atomic_add_fetch(&seq, 1u, __ATOMIC_RELAXED);
    msg.hdr.ts_ns = sc_now_ns();
    if (v != NULL)
        memcpy(msg.v, v, sizeof msg.v);
    memset(&reply, 0, sizeof reply);

    /* Bound both SEND- and REPLY-blocked time: a revoked, stuck or
     * compromised server must never hold this client indefinitely. */
    TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY, NULL, &timeout, NULL);
    if (MsgSend(coid, &msg, sizeof msg, &reply, sizeof reply) == -1)
        return errno;
    if (reply_out != NULL)
        *reply_out = reply;
    return reply.status;
}

/* ---- process registry ----------------------------------------------------
 * The target image uses secure procfs (files under /proc/<pid> are mode 0000), so names
 * cannot be read from /proc. Each SAFE-CUT process publishes its own pid in a
 * shared registry slot keyed by node. The registry only labels pids with names;
 * edges and message senders always come from the kernel (ConnectServerInfo,
 * _msg_info). Entries are validated with kill(pid, 0). */
static void *registry_open(int writable)
{
    int fd = shm_open(SC_REGISTRY_SHM, writable ? (O_RDWR | O_CREAT) : O_RDONLY, 0644);
    if (fd == -1)
        return NULL;
    size_t size = sizeof(sc_reg_slot_t) * SC_NODE_COUNT;
    struct stat st;
    if (fstat(fd, &st) == -1 ||
        (st.st_size < (off_t)size && (!writable || ftruncate(fd, (off_t)size) == -1))) {
        close(fd);
        return NULL;
    }
    void *p = mmap(NULL, size, writable ? PROT_READ | PROT_WRITE : PROT_READ, MAP_SHARED, fd, 0);
    close(fd);
    return p == MAP_FAILED ? NULL : p;
}

/* Lookups always use a read-only mapping. */
static const sc_reg_slot_t *registry_map(void)
{
    static const sc_reg_slot_t *reg;
    if (reg == NULL)
        reg = registry_open(0);
    return reg;
}

/* Unprivileged (legacy) mode: each node writes its own slot. Under a root
 * sc_launchd the registry is root-owned and read-only here: nodes were
 * registered by the launcher before exec, and operator tools ask it. */
static void registry_publish(sc_node_t self)
{
    if (self <= SC_NODE_NONE || self >= SC_NODE_COUNT)
        return;
    sc_reg_slot_t *reg = registry_open(1);
    if (reg != NULL) {
        reg[self].start_ns = sc_now_ns();
        reg[self].uid = (uint32_t)getuid();
        __atomic_store_n(&reg[self].pid, (int32_t)getpid(), __ATOMIC_RELEASE);
        munmap(reg, sizeof(sc_reg_slot_t) * SC_NODE_COUNT);
        return;
    }
    if (self == SC_NODE_OPERATOR || self == SC_NODE_BENCH) {
        sc_ld_msg_t m = { .type = SC_LD_REGISTER, .node = (uint16_t)self };
        sc_ld_reply_t r;
        int err = sc_ld_request(&m, &r);
        if (err != 0 || r.status != 0)
            fprintf(stderr, "warning: registration via %s failed (%s)\n", SC_LAUNCHD_NAME,
                    strerror(err ? err : r.status));
    }
}

int sc_ld_request(const sc_ld_msg_t *m, sc_ld_reply_t *rep)
{
    int coid = name_open(SC_LAUNCHD_NAME, 0);
    if (coid == -1)
        return errno ? errno : ENOENT;
    memset(rep, 0, sizeof *rep);
    int rc = MsgSend(coid, m, sizeof *m, rep, sizeof *rep);
    int err = rc == -1 ? errno : 0;
    ConnectDetach(coid);
    return err;
}

static int pid_alive(pid_t pid)
{
    return pid > 0 && (kill(pid, 0) == 0 || errno == EPERM);
}

pid_t sc_node_pid(sc_node_t node)
{
    const sc_reg_slot_t *reg = registry_map();
    if (reg == NULL || node <= SC_NODE_NONE || node >= SC_NODE_COUNT)
        return -1;
    pid_t pid = __atomic_load_n(&reg[node].pid, __ATOMIC_ACQUIRE);
    return pid_alive(pid) ? pid : -1;
}

sc_node_t sc_pid_node(int32_t pid)
{
    /* Hot path (every guarded message): memory reads only, no syscalls. The
     * kernel-reported pid is live by definition; the slot says which node. */
    const sc_reg_slot_t *reg = registry_map();
    if (reg == NULL || pid <= 0)
        return SC_NODE_NONE;
    for (int n = SC_NODE_NONE + 1; n < SC_NODE_COUNT; n++)
        if (__atomic_load_n(&reg[n].pid, __ATOMIC_ACQUIRE) == pid)
            return (sc_node_t)n;
    return SC_NODE_NONE;
}

int sc_pid_name(pid_t pid, char *buf, size_t len)
{
    for (int n = SC_NODE_NONE + 1; n < SC_NODE_COUNT; n++) {
        if (sc_node_pid((sc_node_t)n) == pid) {
            snprintf(buf, len, "%s", sc_node_name((sc_node_t)n));
            return 0;
        }
    }
    return -1;
}

pid_t sc_find_pid(const char *exe_name)
{
    sc_node_t node = sc_node_from_name(exe_name);
    return node == SC_NODE_NONE ? -1 : sc_node_pid(node);
}

int sc_send_to(sc_node_t server, int *coid, uint16_t type, const int32_t v[4],
               sc_reply_t *reply_out)
{
    if (*coid == -1 && (*coid = name_open(sc_chan_name(server), 0)) == -1)
        return ENOTCONN;
    int err = sc_send(*coid, type, v, reply_out);
    if (err == ESRCH || err == EBADF || err == ENOTCONN) {
        ConnectDetach(*coid);                   /* server gone: reconnect next time */
        *coid = -1;
    }
    return err;
}

sc_vstate_t *sc_vstate_map(void)
{
    static sc_vstate_t *vs;
    if (vs != NULL)
        return vs;
    /* Writers (sensor, brake) may open it read-write; under sc_launchd every
     * other node can only read it, and gets a read-only mapping. */
    int rw = 1;
    int fd = shm_open(SC_VSTATE_SHM, O_RDWR | O_CREAT, 0644);
    if (fd == -1 && errno == EACCES) {
        rw = 0;
        fd = shm_open(SC_VSTATE_SHM, O_RDONLY, 0);
    }
    if (fd == -1)
        return NULL;
    struct stat st;
    if (fstat(fd, &st) == -1 ||
        (st.st_size < (off_t)sizeof(sc_vstate_t) &&
         (!rw || ftruncate(fd, sizeof(sc_vstate_t)) == -1))) {
        close(fd);
        return NULL;
    }
    void *p = mmap(NULL, sizeof(sc_vstate_t), rw ? PROT_READ | PROT_WRITE : PROT_READ,
                   MAP_SHARED, fd, 0);
    close(fd);
    if (p == MAP_FAILED)
        return NULL;
    vs = p;
    return vs;
}

int sc_send_raw(int coid, const void *msg, size_t len, sc_reply_t *reply_out)
{
    sc_reply_t reply;
    uint64_t timeout = SC_SEND_TIMEOUT_NS;
    memset(&reply, 0, sizeof reply);
    TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY, NULL, &timeout, NULL);
    if (MsgSend(coid, msg, len, &reply, sizeof reply) == -1)
        return errno;
    if (reply_out != NULL)
        *reply_out = reply;
    return reply.status;
}
