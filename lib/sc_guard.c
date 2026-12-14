/* sc_guard.c - server receive pool with allowlist + revocation enforcement. */
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/iomsg.h>
#include <sys/mman.h>
#include <sys/neutrino.h>
#include <sys/stat.h>
#include "sc_common.h"
#include "sc_guard.h"

#define SC_REVTAB_RETRY_NS (500ull * 1000000ull)

static sc_tel_t *tel_create(sc_node_t self)
{
    char name[64];
    snprintf(name, sizeof name, SC_TEL_SHM_FMT, sc_node_name(self));
    int fd = shm_open(name, O_RDWR | O_CREAT, 0644);
    if (fd == -1)
        return NULL;
    if (ftruncate(fd, sizeof(sc_tel_t)) == -1) {
        close(fd);
        return NULL;
    }
    sc_tel_t *tel = mmap(NULL, sizeof *tel, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (tel == MAP_FAILED)
        return NULL;
    memset(tel, 0, sizeof *tel);
    tel->node = (uint32_t)self;
    tel->pid = (int32_t)getpid();
    __atomic_store_n(&tel->magic, SC_TEL_MAGIC, __ATOMIC_RELEASE);
    return tel;
}

static void try_map_revtab(sc_server_t *srv)
{
    if (srv->revtab_fixed || __atomic_load_n(&srv->revtab, __ATOMIC_ACQUIRE) != NULL)
        return;
    uint64_t now = sc_now_ns();
    if (now < srv->next_map_attempt_ns || pthread_mutex_trylock(&srv->map_lock) != EOK)
        return;
    if (srv->revtab == NULL && now >= srv->next_map_attempt_ns) {
        srv->next_map_attempt_ns = now + SC_REVTAB_RETRY_NS;
        int fd = shm_open(SC_REVTAB_SHM, O_RDONLY, 0);
        struct stat st;
        if (fd != -1 && fstat(fd, &st) == 0 && st.st_size >= (off_t)sizeof(sc_revtab_t)) {
            void *p = mmap(NULL, sizeof(sc_revtab_t), PROT_READ, MAP_SHARED, fd, 0);
            if (p != MAP_FAILED) {
                __atomic_store_n(&srv->revtab, (const sc_revtab_t *)p, __ATOMIC_RELEASE);
                sc_log("guard: revocation table mapped read-only");
            }
        }
        if (fd != -1)
            close(fd);
    }
    pthread_mutex_unlock(&srv->map_lock);
}

sc_decision_t sc_guard_decide(sc_server_t *srv, int32_t pid, uint32_t type_id, uint16_t msg_type)
{
    sc_decision_t d = { SC_ALLOW, SC_NODE_NONE, 0, 0 };
    d.src_node = (uint16_t)(srv->resolve ? srv->resolve(pid) : SC_NODE_NONE);
    if (!srv->guard_enabled)
        return d;

    int arc = d.src_node == SC_NODE_NONE ? -1
            : sc_topo_find(srv->topo, d.src_node, (uint16_t)srv->self, msg_type);
    if (arc < 0) {                                  /* default deny */
        d.action = SC_DENY;
        d.undeclared = 1;
        return d;
    }
    uint16_t flags = srv->topo->arcs[arc].flags;
    if (flags & (SC_ARC_CONTROL | SC_ARC_SAFETY_ALWAYS)) {
        d.safety = (flags & SC_ARC_SAFETY_ALWAYS) != 0;
        return d;   /* control plane and always-on safety (eCall) are never revocable,
                     * whatever the table says - even if its writer is compromised */
    }
    d.safety = (flags & (SC_ARC_SAFETY_ALWAYS | SC_ARC_SAFETY_MOVING)) != 0;

    try_map_revtab(srv);
    const sc_revtab_t *t = __atomic_load_n(&srv->revtab, __ATOMIC_ACQUIRE);
    if (t == NULL)
        return d;                                   /* nothing revoked yet */

    uint32_t version = 0;
    sc_action_t a = d.safety
        ? sc_revtab_match_explicit(t, d.src_node, type_id, (uint16_t)srv->self, msg_type, &version)
        : sc_revtab_match(t, d.src_node, type_id, (uint16_t)srv->self, msg_type, &version);
    if (a == SC_TABLE_INVALID) {
        d.action = d.safety ? SC_ALLOW : SC_DENY;
        return d;
    }
    if (srv->tel != NULL && __atomic_load_n(&srv->tel->table_version, __ATOMIC_RELAXED) != version) {
        __atomic_store_n(&srv->tel->ack_ns, sc_now_ns(), __ATOMIC_RELAXED);
        __atomic_store_n(&srv->tel->table_version, version, __ATOMIC_RELEASE); /* ACK */
    }
    d.action = a;
    return d;
}

/* Node owning the sender's session: every SAFE-CUT node calls setsid(), so a
 * helper forked by a node inherits that node's pid as its session id. */
static uint16_t attribute(sc_server_t *srv, int32_t scoid)
{
    struct _client_info ci;
    memset(&ci, 0, sizeof ci);
    if (srv->resolve == NULL || ConnectClientInfo(scoid, &ci, 0) == -1)
        return SC_NODE_NONE;
    return (uint16_t)srv->resolve(ci.sid);
}

static void tel_record(sc_server_t *srv, const struct _msg_info *info, uint16_t msg_type,
                       const sc_decision_t *d)
{
    sc_tel_t *tel = srv->tel;
    if (tel == NULL)
        return;
    /* Refused-by-allowlist traffic is aggregated per sender (key 0) so an
     * attacker cannot exhaust the flow table with arbitrary message types. */
    if (d->undeclared)
        msg_type = 0;
    uint64_t now = sc_now_ns();
    pthread_mutex_lock(&srv->tel_lock);             /* one writer at a time */
    sc_tel_flow_t *f = NULL;
    for (uint32_t i = 0; i < tel->nflows; i++) {
        if (tel->flows[i].src_pid == info->pid && tel->flows[i].msg_type == msg_type) {
            f = &tel->flows[i];
            break;
        }
    }
    if (f == NULL) {
        if (tel->nflows < SC_TEL_MAX_FLOWS) {
            f = &tel->flows[tel->nflows];
        } else {
            /* Full: recycle the flow idle the longest (> 5 s). */
            uint64_t oldest = now;
            for (uint32_t i = 0; i < SC_TEL_MAX_FLOWS; i++)
                if (tel->flows[i].last_ns < oldest) {
                    oldest = tel->flows[i].last_ns;
                    f = &tel->flows[i];
                }
            if (f != NULL && now - oldest < 5000000000ull)
                f = NULL;
            if (f == NULL) {
                tel->dropped_flows++;
                pthread_mutex_unlock(&srv->tel_lock);
                return;
            }
        }
        __atomic_store_n(&f->msg_type, 0, __ATOMIC_RELAXED);
        f->accepted = f->denied = f->denied_undeclared = 0;
        f->src_pid = info->pid;
        f->src_node = d->src_node;
        f->attrib_node = d->src_node == SC_NODE_NONE ? attribute(srv, info->scoid) : d->src_node;
        f->first_ns = now;
        __atomic_store_n(&f->msg_type, msg_type, __ATOMIC_RELEASE);
        if (f == &tel->flows[tel->nflows])
            __atomic_store_n(&tel->nflows, tel->nflows + 1u, __ATOMIC_RELEASE);
    }
    if (d->action == SC_ALLOW)
        f->accepted++;
    else if (d->undeclared) {
        f->denied_undeclared++;
        tel->denied_undeclared++;
    } else
        f->denied++;
    __atomic_store_n(&f->last_ns, now, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&srv->tel_lock);
}

int sc_server_init(sc_server_t *srv, sc_node_t self)
{
    memset(srv, 0, sizeof *srv);
    srv->self = self;
    srv->guard_enabled = 1;
    srv->topo = &sc_topology;
    srv->resolve = sc_pid_node;
    srv->nthreads = SC_SERVER_THREADS;
    srv->serialize_handlers = 1;
    pthread_mutexattr_t ma;                         /* no priority inversion on the hot path */
    pthread_mutexattr_init(&ma);
    pthread_mutexattr_setprotocol(&ma, PTHREAD_PRIO_INHERIT);
    pthread_mutex_init(&srv->map_lock, &ma);
    pthread_mutex_init(&srv->tel_lock, &ma);
    pthread_mutex_init(&srv->handler_lock, &ma);
    pthread_mutexattr_destroy(&ma);

    srv->attach = name_attach(NULL, sc_chan_name(self), 0);
    if (srv->attach == NULL) {
        sc_log("name_attach(%s) failed: %s", sc_chan_name(self), strerror(errno));
        return -1;
    }
    srv->tel = tel_create(self);
    if (srv->tel == NULL)
        sc_log("warning: telemetry object unavailable: %s", strerror(errno));
    try_map_revtab(srv);
    return 0;
}

/* In-flight requests, so an UNBLOCK pulse only ever errors a request that is
 * really being handled, and each request is answered exactly once. */
static int inflight_begin(sc_server_t *srv, rcvid_t rcvid)
{
    pthread_mutex_lock(&srv->tel_lock);
    for (int i = 0; i < SC_MAX_INFLIGHT; i++)
        if (srv->inflight[i] == 0) {
            srv->inflight[i] = rcvid;
            pthread_mutex_unlock(&srv->tel_lock);
            return i;
        }
    pthread_mutex_unlock(&srv->tel_lock);
    return -1;
}

/* Returns 1 if the caller may still reply to rcvid (and claims the reply). */
static int inflight_end(sc_server_t *srv, int slot, rcvid_t rcvid)
{
    int mine = 0;
    pthread_mutex_lock(&srv->tel_lock);
    if (slot >= 0 && srv->inflight[slot] == rcvid) {
        srv->inflight[slot] = 0;
        mine = 1;
    } else if (slot < 0) {
        mine = 1;
    }
    pthread_mutex_unlock(&srv->tel_lock);
    return mine;
}

static void unblock(sc_server_t *srv, rcvid_t rcvid)
{
    pthread_mutex_lock(&srv->tel_lock);
    for (int i = 0; i < SC_MAX_INFLIGHT; i++)
        if (rcvid != 0 && srv->inflight[i] == rcvid) {
            srv->inflight[i] = 0;                   /* handler's reply is now void */
            MsgError(rcvid, ETIMEDOUT);
            break;
        }
    pthread_mutex_unlock(&srv->tel_lock);
}

static void *receive_loop(void *arg)
{
    sc_server_t *srv = arg;
    union {
        sc_msg_t      msg;
        sc_alert_t    alert;
        struct _pulse pulse;
        uint16_t      type;
        uint8_t       raw[128];
    } buf;
    struct _msg_info info;

    for (;;) {
        rcvid_t rcvid = MsgReceive(srv->attach->chid, &buf, sizeof buf, &info);
        if (rcvid == -1) {
            if (errno == EINTR)
                continue;
            sc_log("MsgReceive failed: %s", strerror(errno));
            return NULL;
        }
        if (rcvid == 0) {                       /* pulse */
            if (buf.pulse.code == _PULSE_CODE_DISCONNECT)
                ConnectDetach(buf.pulse.scoid);  /* client gone: release its scoid */
            else if (buf.pulse.code == _PULSE_CODE_UNBLOCK)
                unblock(srv, buf.pulse.value.sival_int);   /* only if really in flight */
            continue;
        }
        if (info.msglen < (ssize_t)sizeof buf.type) {
            MsgError(rcvid, EBADMSG);
            continue;
        }
        if (buf.type == _IO_CONNECT) {           /* name_open() handshake */
            MsgReply(rcvid, EOK, NULL, 0);
            continue;
        }
        if (buf.type >= _IO_BASE && buf.type <= _IO_MAX) {
            MsgError(rcvid, ENOSYS);
            continue;
        }
        if (info.msglen < (ssize_t)sizeof(sc_hdr_t)) {
            MsgError(rcvid, EBADMSG);
            continue;
        }
        if (info.msglen < (ssize_t)sizeof buf)
            memset(buf.raw + info.msglen, 0, sizeof buf - (size_t)info.msglen);

        uint64_t c0 = ClockCycles();
        sc_decision_t d = sc_guard_decide(srv, info.pid, info.type_id, buf.msg.hdr.type);
        if (srv->tel != NULL) {
            __atomic_fetch_add(&srv->tel->guard_cycles, ClockCycles() - c0, __ATOMIC_RELAXED);
            __atomic_fetch_add(&srv->tel->guard_calls, 1, __ATOMIC_RELAXED);
        }
        tel_record(srv, &info, buf.msg.hdr.type, &d);
        if (d.action != SC_ALLOW) {
            MsgError(rcvid, EPERM);
            continue;
        }

        sc_reply_t reply;
        memset(&reply, 0, sizeof reply);
        int slot = inflight_begin(srv, rcvid);
        if (srv->serialize_handlers)
            pthread_mutex_lock(&srv->handler_lock);
        srv->handler(srv->ctx, &info, &buf.msg, &reply);
        if (srv->serialize_handlers)
            pthread_mutex_unlock(&srv->handler_lock);
        if (inflight_end(srv, slot, rcvid))
            MsgReply(rcvid, EOK, &reply, sizeof reply);
    }
}

void sc_server_run(sc_server_t *srv, sc_handler_t handler, void *ctx)
{
    srv->handler = handler;
    srv->ctx = ctx;
    for (unsigned i = 1; i < srv->nthreads; i++) {
        pthread_t tid;
        if (pthread_create(&tid, NULL, receive_loop, srv) != EOK)
            sc_log("warning: receive thread %u not started", i);
    }
    receive_loop(srv);
}
