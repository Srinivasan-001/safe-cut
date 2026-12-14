/* sc_resp_mgr.c - SAFE-CUT response manager (M2 closed loop).
 *
 * Owns the revocation table (only writer) and runs the response loop:
 *
 *   ALERT (from sc_ids) -> PLAN (min cut, sc_plan) -> ENFORCE (table entries,
 *   node-keyed, tagged with a plan id) -> VERIFY (guards ACK, attack flows
 *   refused, every safety arc still permitted and periodic ones still flowing)
 *   -> VERIFIED | ROLLBACK (+ minimal-risk maneuver) | ESCALATE (kill).
 *
 *   CONFLICT (only safety arcs separate attacker and goal): engage the
 *   minimal-risk maneuver (controlled stop), wait for standstill, re-plan with
 *   moving-only chains relaxed, then isolate the compromised node.
 *
 * Every decision is appended to a SHA-256 hash-chained audit log (audit.log).
 * Operator revocations (sc_revoke) are verified the same way.
 * -X  fault injection: accept operator revocations of safety arcs, so the
 *     verifier's rollback can be demonstrated.
 */
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include "sc_audit.h"
#include "sc_launchd.h"
#include "sc_common.h"
#include "sc_guard.h"
#include "sc_plan.h"

#define VERIFY_NS          (1500ull * 1000000ull)
#define STANDSTILL_WAIT_MS 15000
#define QUEUE_LEN          32

typedef enum { INC_NONE = 0, INC_MONITOR, INC_CONTAINED, INC_MRM, INC_ISOLATED } incident_t;
typedef enum { JOB_ALERT, JOB_VERIFY_OPERATOR } job_kind_t;

typedef struct {
    job_kind_t kind;
    sc_alert_t alert;
    uint16_t   plan_id;
    uint64_t   rx_ns;
} job_t;

typedef struct { uint16_t src, dst, msg; } arc_t;

static sc_revtab_t    *table;
static pthread_mutex_t table_lock = PTHREAD_MUTEX_INITIALIZER;
static sc_audit_t      audit;
static pthread_mutex_t audit_lock = PTHREAD_MUTEX_INITIALIZER;
static uint16_t        plan_counter;
static int             fault_inject;
static int             kill_fault;    /* -K: test the failed-kill path */
static incident_t      incident[SC_NODE_COUNT];
static pthread_mutex_t incident_lock = PTHREAD_MUTEX_INITIALIZER;
static int             responding;                  /* responder busy (under incident_lock) */

/* Plan ids are taken from two threads; 0 means "manual" and is never used. */
static uint16_t new_plan_id(void)
{
    uint16_t id;
    do
        id = __atomic_add_fetch(&plan_counter, 1, __ATOMIC_RELAXED);
    while (id == 0);
    return id;
}

static incident_t get_incident(uint16_t n)
{
    pthread_mutex_lock(&incident_lock);
    incident_t i = incident[n];
    pthread_mutex_unlock(&incident_lock);
    return i;
}

static void set_incident(uint16_t n, incident_t i)
{
    pthread_mutex_lock(&incident_lock);
    incident[n] = i;
    pthread_mutex_unlock(&incident_lock);
}
static sc_plan_ws_t    ws;                       /* responder thread only */

static job_t           queue[QUEUE_LEN];
static unsigned        q_head, q_tail;
static pthread_mutex_t q_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  q_cond = PTHREAD_COND_INITIALIZER;

/* ---- audit ---------------------------------------------------------------- */
static void record(const char *event, const char *fmt, ...)
{
    char payload[256], head[65];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(payload, sizeof payload, fmt, ap);
    va_end(ap);
    pthread_mutex_lock(&audit_lock);
    if (sc_audit_append(&audit, sc_now_ns(), event, payload) != 0)
        sc_log("AUDIT WRITE FAILED for %s: %s", event, strerror(errno));
    sc_audit_hex(audit.head, head);
    uint64_t seq = audit.seq;
    pthread_mutex_unlock(&audit_lock);
    sc_log("%-9s %s  [audit #%llu head %.16s]", event, payload, (unsigned long long)seq, head);
}

/* ---- table ---------------------------------------------------------------- */
static sc_revtab_t *create_table(void)
{
    /* Keep an existing object instead of unlinking it: guards that already
     * map it keep seeing the live table after a response-manager restart. */
    int fd = shm_open(SC_REVTAB_SHM, O_RDWR | O_CREAT, 0644);
    if (fd == -1)
        return NULL;
    if (ftruncate(fd, sizeof(sc_revtab_t)) == -1) {
        close(fd);
        return NULL;
    }
    sc_revtab_t *t = mmap(NULL, sizeof *t, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (t == MAP_FAILED)
        return NULL;
    sc_revtab_reset(t);
    return t;
}

static uint32_t table_version(void)
{
    return __atomic_load_n(&table->version, __ATOMIC_ACQUIRE);
}

static uint32_t apply(const arc_t *arcs, unsigned n, uint16_t plan_id, unsigned *added)
{
    pthread_mutex_lock(&table_lock);
    *added = 0;
    for (unsigned i = 0; i < n; i++) {
        sc_rev_entry_t e = { .src_node = arcs[i].src, .plan_id = plan_id, .src_type = SC_ANY_TYPE,
                             .dst_node = arcs[i].dst, .msg_type = arcs[i].msg, .action = SC_DENY };
        if (sc_revtab_add(table, &e) != 0)
            sc_log("warning: table rejected entry %s->%s", sc_node_name(arcs[i].src),
                   sc_node_name(arcs[i].dst));
        else
            (*added)++;
    }
    uint32_t v = table->version;
    pthread_mutex_unlock(&table_lock);
    return v;
}

static int rollback(uint16_t plan_id)
{
    pthread_mutex_lock(&table_lock);
    int n = sc_revtab_remove_plan(table, plan_id);
    pthread_mutex_unlock(&table_lock);
    return n;
}

/* ---- telemetry (read-only views of every guard) ---------------------------- */
static const sc_tel_t *tel_of(uint16_t node)
{
    static const sc_tel_t *tels[SC_NODE_COUNT];
    if (node == SC_NODE_NONE || node >= SC_NODE_COUNT)
        return NULL;
    if (tels[node] == NULL) {
        char name[64];
        snprintf(name, sizeof name, SC_TEL_SHM_FMT, sc_node_name((sc_node_t)node));
        int fd = shm_open(name, O_RDONLY, 0);
        struct stat st;
        if (fd == -1)
            return NULL;
        if (fstat(fd, &st) == -1 || st.st_size < (off_t)sizeof(sc_tel_t)) {
            close(fd);                              /* not sized yet: would SIGBUS */
            return NULL;
        }
        const sc_tel_t *t = mmap(NULL, sizeof *t, PROT_READ, MAP_SHARED, fd, 0);
        close(fd);
        if (t == MAP_FAILED)
            return NULL;
        tels[node] = t;
    }
    return __atomic_load_n(&tels[node]->magic, __ATOMIC_ACQUIRE) == SC_TEL_MAGIC ? tels[node] : NULL;
}

/* Messages of type msg from node src accepted at dst; *recent: sent within 1 s. */
static uint32_t accepted(uint16_t src, uint16_t dst, uint16_t msg, int *recent)
{
    const sc_tel_t *t = tel_of(dst);
    uint32_t total = 0;
    uint64_t now = sc_now_ns();
    if (recent)
        *recent = 0;
    if (t == NULL)
        return 0;
    uint32_t n = __atomic_load_n(&t->nflows, __ATOMIC_ACQUIRE);
    for (uint32_t i = 0; i < n && i < SC_TEL_MAX_FLOWS; i++) {
        const sc_tel_flow_t *f = &t->flows[i];
        if (f->src_node == src && f->msg_type == msg) {
            total += f->accepted;
            if (recent && now - f->last_ns < 1000000000ull)
                *recent = 1;
        }
    }
    return total;
}

static int vehicle_moving(void)
{
    sc_vstate_t *vs = sc_vstate_map();
    return vs == NULL || vs->magic != SC_VSTATE_MAGIC ||
           __atomic_load_n(&vs->speed_cms, __ATOMIC_ACQUIRE) > 0;
}

/* ---- verification ----------------------------------------------------------- */
typedef enum { V_OK = 0, V_FAIL_SAFETY, V_FAIL_ATTACK, V_FAIL_ACK, V_SAFETY_STALL } verdict_t;

static verdict_t verify(const arc_t *cut, unsigned ncut, uint32_t version, char *why, size_t len)
{
    const sc_topo_t *T = &sc_topology;
    int moving = vehicle_moving();
    uint32_t base[64], attack0[SC_REVTAB_MAX];
    int recent[64];

    for (unsigned i = 0; i < T->narcs && i < 64; i++)
        base[i] = accepted(T->arcs[i].src, T->arcs[i].dst, T->arcs[i].msg, &recent[i]);

    /* 1. every guard on a cut arc's server acknowledges the new table */
    uint64_t deadline = sc_now_ns() + VERIFY_NS;
    for (unsigned k = 0; k < ncut; k++) {
        const sc_tel_t *t = tel_of(cut[k].dst);
        if (t == NULL) {                             /* no evidence is not a pass */
            snprintf(why, len, "no telemetry from %s", sc_node_name(cut[k].dst));
            return V_FAIL_ACK;
        }
        while (__atomic_load_n(&t->table_version, __ATOMIC_ACQUIRE) < version) {
            if (sc_now_ns() >= deadline) {
                snprintf(why, len, "%s did not ACK v%u", sc_node_name(cut[k].dst), version);
                return V_FAIL_ACK;
            }
            sc_sleep_ms(5);
        }
    }
    for (unsigned k = 0; k < ncut; k++)
        attack0[k] = accepted(cut[k].src, cut[k].dst, cut[k].msg, NULL);

    while (sc_now_ns() < deadline)
        sc_sleep_ms(20);

    /* 2. the attack flows are refused: nothing more accepted on a cut arc */
    for (unsigned k = 0; k < ncut; k++)
        if (accepted(cut[k].src, cut[k].dst, cut[k].msg, NULL) != attack0[k]) {
            snprintf(why, len, "%s->%s %s still accepted", sc_node_name(cut[k].src),
                     sc_node_name(cut[k].dst), sc_msg_name(cut[k].msg));
            return V_FAIL_ATTACK;
        }

    /* 3. every active safety arc is still permitted; periodic ones that were
     *    flowing before the response are still flowing */
    for (unsigned i = 0; i < T->narcs && i < 64; i++) {
        const sc_topo_arc_t *a = &T->arcs[i];
        int active = (a->flags & SC_ARC_SAFETY_ALWAYS) || (moving && (a->flags & SC_ARC_SAFETY_MOVING));
        if (!active)
            continue;
        if (sc_revtab_match_explicit(table, a->src, 0, a->dst, a->msg, NULL) != SC_ALLOW) {
            snprintf(why, len, "safety arc %s->%s %s is revoked", sc_node_name(a->src),
                     sc_node_name(a->dst), sc_msg_name(a->msg));
            return V_FAIL_SAFETY;
        }
        if ((a->flags & SC_ARC_PERIODIC) && recent[i] &&
            accepted(a->src, a->dst, a->msg, NULL) < base[i] + 2) {
            /* Permitted but silent: not caused by this cut, so do not undo the
             * containment (an attacker could starve an arc to force a rollback). */
            snprintf(why, len, "safety arc %s->%s %s permitted but stalled", sc_node_name(a->src),
                     sc_node_name(a->dst), sc_msg_name(a->msg));
            return V_SAFETY_STALL;
        }
    }
    snprintf(why, len, "attack refused, all safety chains alive");
    return V_OK;
}

/* ---- actions ----------------------------------------------------------------- */
static void engage_mrm(void)
{
    static int coid_brake = -1, coid_steer = -1;
    int eb = sc_send_to(SC_NODE_BRAKE, &coid_brake, SC_MSG_MRM_ENGAGE, NULL, NULL);
    int es = sc_send_to(SC_NODE_STEER, &coid_steer, SC_MSG_MRM_ENGAGE, NULL, NULL);
    record("MRM", "minimal-risk maneuver: brake=%s steer=%s", eb ? strerror(eb) : "engaged",
           es ? strerror(es) : "engaged");
}

static int wait_standstill(void)
{
    sc_vstate_t *vs = sc_vstate_map();
    for (int waited = 0; vs != NULL && waited < STANDSTILL_WAIT_MS; waited += 50) {
        if (__atomic_load_n(&vs->speed_cms, __ATOMIC_ACQUIRE) == 0)
            return 1;
        sc_sleep_ms(50);
    }
    return 0;
}

/* L2: kill an UNREGISTERED helper of a node. Refuses our own pid, registered
 * nodes (so a safety node is never killed), dead pids, and pids the kernel
 * reports in another session. QNX may refuse getsid() across sessions
 * (EPERM); the guard's ConnectClientInfo attribution is then the evidence. */
/* Pids already escalated: several servers refuse the same helper, and each
 * refusal can raise an alert. Escalate a pid once (for 10 s, against reuse). */
/* A pid's entry lives ESC_WINDOW_NS after its last attempt (against reuse).
 * A kill that worked closes the escalation; a refused one may be retried by a
 * later alert, at most KILL_ATTEMPTS times in all (each audited as
 * ESCALATE-FAILED), so an unkillable process cannot flood the audit chain. */
#define ESCALATED_MAX 16
#define KILL_ATTEMPTS 3
#define ESC_WINDOW_NS 10000000000ull
static struct { int32_t pid; uint64_t at_ns; int killed; int failed; } escalated[ESCALATED_MAX];
static unsigned escalated_next;

static int esc_slot(int32_t pid)
{
    uint64_t now = sc_now_ns();
    for (unsigned i = 0; i < ESCALATED_MAX; i++)
        if (escalated[i].pid == pid && now - escalated[i].at_ns < ESC_WINDOW_NS)
            return (int)i;
    return -1;
}

/* Record an attempt; returns the pid's failure count so far. */
static int esc_note(int32_t pid, int killed)
{
    int i = esc_slot(pid);
    if (i < 0) {
        i = (int)escalated_next;
        escalated_next = (escalated_next + 1) % ESCALATED_MAX;
        escalated[i].pid = pid;
        escalated[i].killed = escalated[i].failed = 0;
    }
    escalated[i].at_ns = sc_now_ns();
    if (killed)
        escalated[i].killed = 1;
    else
        escalated[i].failed++;
    return escalated[i].failed;
}

static void kill_helper(uint16_t node, int32_t pid, const char *why)
{
    const char *refuse = NULL;
    int slot = pid > 0 ? esc_slot(pid) : -1;
    if (slot >= 0 && escalated[slot].killed) {
        sc_log("helper pid %d of %s already killed; alert merged", pid,
               sc_node_name((sc_node_t)node));
        return;
    }
    if (slot >= 0 && escalated[slot].failed >= KILL_ATTEMPTS) {
        sc_log("helper pid %d of %s: kill failed %d times; not retried", pid,
               sc_node_name((sc_node_t)node), KILL_ATTEMPTS);
        return;
    }
    pid_t owner = sc_node_pid((sc_node_t)node);
    pid_t sid;
    if (pid <= 0 || pid == getpid())
        refuse = "invalid pid";
    else if (sc_pid_node(pid) != SC_NODE_NONE)
        refuse = "pid is a registered node";
    else if (kill(pid, 0) == -1 && errno == ESRCH)   /* EPERM: alive, other uid */
        refuse = "pid no longer exists";
    else if (owner <= 0)
        refuse = "suspect node not running";
    else if ((sid = getsid(pid)) == -1 && errno != EPERM)
        refuse = "cannot read the pid's session";     /* fail closed */
    else if (sid != -1 && sid != owner)
        refuse = "pid not in the suspect node's session";
    /* sid == -1 with EPERM: not allowed to read it here; the root launcher's
     * broker re-checks the session itself and refuses if it cannot. */
    if (refuse != NULL) {
        record("REFUSED", "kill pid %d for %s: %s", pid, sc_node_name((sc_node_t)node), refuse);
        return;
    }
    int rc;
    if (kill_fault) {                              /* -K: as if every kill were refused */
        rc = -1;
        errno = EPERM;
    } else if ((rc = kill(pid, SIGKILL)) == -1 && errno == EPERM) {
        /* Helper runs under another uid: ask the root launcher, which
         * re-checks registration and session before killing. */
        sc_ld_msg_t m = { .type = SC_LD_KILL, .node = node, .pid = pid };
        sc_ld_reply_t rep;
        int err = sc_ld_request(&m, &rep);
        rc = err == 0 && rep.status == 0 ? 0 : -1;
        errno = err ? err : rep.status;
    }
    if (rc == 0) {
        record("ESCALATE", "L2 kill %s pid %d (%s): killed", sc_node_name((sc_node_t)node),
               pid, why);
        esc_note(pid, 1);
    } else {
        const char *err = strerror(errno);
        int n = esc_note(pid, 0);
        record("ESCALATE-FAILED", "L2 kill %s pid %d (%s): %s%s (attempt %d of %d)",
               sc_node_name((sc_node_t)node), pid, why, err,
               kill_fault ? " [injected, -K]" : "", n, KILL_ATTEMPTS);
    }
}

static unsigned cut_arcs(const sc_plan_t *p, arc_t *out, char *desc, size_t len)
{
    size_t used = 0;
    desc[0] = '\0';
    for (unsigned i = 0; i < p->ncut; i++) {
        const sc_topo_arc_t *a = &sc_topology.arcs[p->cut[i]];
        out[i] = (arc_t){ a->src, a->dst, a->msg };
        if (used < len)
            used += (size_t)snprintf(desc + used, len - used, "%s%s->%s %s", i ? ", " : "",
                                     sc_node_name((sc_node_t)a->src), sc_node_name((sc_node_t)a->dst),
                                     sc_msg_name(a->msg));
    }
    return p->ncut;
}

/* Enforce a plan and verify it. Returns 1 if verified, 0 if it failed with
 * the cut kept, -1 if the cut was removed again (rolled back or incomplete). */
static int enforce_and_verify(const arc_t *cut, unsigned ncut, uint16_t plan_id,
                              const sc_alert_t *a, uint64_t rx_ns)
{
    char why[160];
    unsigned added;
    uint32_t v = apply(cut, ncut, plan_id, &added);
    if (added != ncut) {                             /* a partial cut is not enforced */
        int n = rollback(plan_id);
        record("FAILED", "plan %u: table accepted %u of %u entries; %d removed, table v%u",
               plan_id, added, ncut, n, table_version());
        return -1;
    }
    uint64_t published = sc_now_ns();
    if (a != NULL && a->evidence_ns != 0 && a->evidence_ns <= published)
        sc_log("CONTAIN plan=%u latency_ms=%.2f (detect %.2f + plan/enforce %.2f)", plan_id,
               (double)(published - a->evidence_ns) / 1e6, (double)(rx_ns - a->evidence_ns) / 1e6,
               (double)(published - rx_ns) / 1e6);
    record("ENFORCE", "plan %u: %u entries, table v%u", plan_id, ncut, v);

    verdict_t r = verify(cut, ncut, v, why, sizeof why);
    if (r == V_FAIL_ACK) {
        record("RETRY", "plan %u: %s", plan_id, why);
        r = verify(cut, ncut, v, why, sizeof why);
    }
    if (r == V_OK) {
        record("VERIFIED", "plan %u: %s", plan_id, why);
        return 1;
    }
    if (r == V_FAIL_SAFETY) {
        int n = rollback(plan_id);
        record("ROLLBACK", "plan %u: %s; %d entries removed, table v%u", plan_id, why, n,
               table_version());
        return -1;
    }
    if (r == V_SAFETY_STALL) {                      /* keep the cut, escalate to safety */
        record("STALL", "plan %u kept: %s", plan_id, why);
        return 0;
    }
    record("FAILED", "plan %u: %s (cut kept)", plan_id, why);
    return 0;
}

/* ---- the response loop ------------------------------------------------------- */
static void respond(const job_t *job)
{
    const sc_alert_t *a = &job->alert;
    uint16_t c = a->suspect_node;
    char desc[200];
    arc_t cut[SC_PLAN_MAX_CUT];

    record("ALERT", "R%u suspect=%s pid=%d %s@%s count=%u", a->rule,
           sc_node_name((sc_node_t)c), a->suspect_pid, sc_msg_name(a->msg_type),
           sc_node_name((sc_node_t)a->target_node), a->count);

    if (c == SC_NODE_NONE || c >= SC_NODE_COUNT) {
        record("NOOP", "unattributed sender pid %d (already refused by the allowlist)",
               a->suspect_pid);
        return;
    }
    /* A refused helper of a known node: evasion -> kill the helper. */
    if (a->rule == SC_RULE_UNDECLARED && a->suspect_pid != sc_node_pid((sc_node_t)c)) {
        kill_helper(c, a->suspect_pid, "unregistered helper attributed by session");
        return;
    }
    if (get_incident(c) >= INC_CONTAINED) {
        sc_log("alert merged into open incident for %s", sc_node_name((sc_node_t)c));
        return;
    }

    int moving = vehicle_moving();
    sc_plan_t p;
    sc_topo_port_t goal = { a->target_node, a->msg_type };
    int r = sc_plan_compute(&ws, &sc_topology, c, moving, &goal, &p);

    if (r == SC_PLAN_ERROR) {
        record("ERROR", "planner failed for %s; engaging MRM if moving", sc_node_name((sc_node_t)c));
        if (moving)
            engage_mrm();
        set_incident(c, INC_MRM);
        return;
    }
    if (r == SC_PLAN_NOOP) {
        set_incident(c, INC_MONITOR);
        record("PLAN", "NOOP: no critical port reachable from %s", sc_node_name((sc_node_t)c));
        return;
    }
    if (r == SC_PLAN_CUT) {
        uint16_t plan_id = new_plan_id();
        unsigned n = cut_arcs(&p, cut, desc, sizeof desc);
        record("PLAN", "plan %u CUT %s cost=%lld (%u vertices, vehicle %s)", plan_id, desc,
               (long long)p.cost, p.nvertices, moving ? "moving" : "stopped");
        set_incident(c, INC_CONTAINED);
        int ev = enforce_and_verify(cut, n, plan_id, a, job->rx_ns);
        if (ev == 1)
            return;
        if (!vehicle_moving()) {                     /* re-read: it may have started */
            if (ev < 0) {                            /* no cut in force: watch again */
                set_incident(c, INC_MONITOR);
                record("REOPEN", "%s: plan %u not in force; next alert re-plans",
                       sc_node_name((sc_node_t)c), plan_id);
            }
            return;
        }
        p.conflict_arc = -2;               /* the cut harmed safety: fall back to the MRM */
        r = SC_PLAN_CONFLICT;
    }
    if (r == SC_PLAN_CONFLICT) {
        if (p.conflict_arc >= 0) {
            const sc_topo_arc_t *ca = &sc_topology.arcs[p.conflict_arc];
            record("PLAN", "CONFLICT: %s cannot be cut off without cutting safety arc %s->%s %s",
                   sc_node_name((sc_node_t)c), sc_node_name((sc_node_t)ca->src),
                   sc_node_name((sc_node_t)ca->dst), sc_msg_name(ca->msg));
        } else if (p.conflict_arc == -1) {
            record("PLAN", "CONFLICT: %s is itself a critical actuator", sc_node_name((sc_node_t)c));
        } else {
            record("PLAN", "CONFLICT: verified cut not possible while moving");
        }
        set_incident(c, INC_MRM);
        if (!moving) {
            record("HOLD", "vehicle stopped; %s kept under watch", sc_node_name((sc_node_t)c));
            return;
        }
        engage_mrm();
        if (!wait_standstill()) {
            record("HOLD", "vehicle not at standstill; %s kept under MRM", sc_node_name((sc_node_t)c));
            return;
        }
        record("STANDSTILL", "vehicle stopped; re-planning with moving-only chains relaxed");
        r = sc_plan_compute(&ws, &sc_topology, c, 0, &goal, &p);
        if (r != SC_PLAN_CUT) {
            record("HOLD", "still no finite cut for %s at standstill (eCall depends on it)",
                   sc_node_name((sc_node_t)c));
            return;
        }
        uint16_t plan_id = new_plan_id();
        unsigned n = cut_arcs(&p, cut, desc, sizeof desc);
        record("PLAN", "plan %u CUT %s cost=%lld (vehicle stopped)", plan_id, desc, (long long)p.cost);
        if (enforce_and_verify(cut, n, plan_id, NULL, job->rx_ns) == 1) {
            /* Isolation by revocation only: a safety node is never killed by
             * SAFE-CUT (its identity could be forged); the MRM stays latched
             * until an operator releases the vehicle. */
            set_incident(c, INC_ISOLATED);
            record("ISOLATED", "%s cut off by revocation at standstill; MRM latched; eCall chain intact",
                   sc_node_name((sc_node_t)c));
        }
    }
}

static void verify_operator(const job_t *job)
{
    arc_t cut[SC_REVTAB_MAX];
    unsigned n = 0;
    pthread_mutex_lock(&table_lock);
    for (uint32_t i = 0; i < table->count && n < SC_REVTAB_MAX; i++)
        if (table->e[i].plan_id == job->plan_id && table->e[i].src_node != SC_ANY_NODE &&
            sc_topo_find(&sc_topology, table->e[i].src_node, table->e[i].dst_node,
                         table->e[i].msg_type) >= 0)
            cut[n++] = (arc_t){ table->e[i].src_node, table->e[i].dst_node, table->e[i].msg_type };
    uint32_t v = table->version;
    pthread_mutex_unlock(&table_lock);

    char why[160];
    verdict_t r = verify(cut, n, v, why, sizeof why);
    if (r == V_FAIL_SAFETY) {
        int k = rollback(job->plan_id);
        record("ROLLBACK", "operator plan %u: %s; %d entries removed, table v%u", job->plan_id,
               why, k, table_version());
    } else if (r == V_SAFETY_STALL) {
        record("STALL", "operator plan %u kept: %s", job->plan_id, why);
    } else {
        record(r == V_OK ? "VERIFIED" : "FAILED", "operator plan %u: %s", job->plan_id, why);
    }
}

static int enqueue(const job_t *j)
{
    int ok = 0;
    pthread_mutex_lock(&q_lock);
    if (q_tail - q_head < QUEUE_LEN) {
        queue[q_tail++ % QUEUE_LEN] = *j;
        pthread_cond_signal(&q_cond);
        ok = 1;
    }
    pthread_mutex_unlock(&q_lock);
    return ok;
}

static void *responder(void *arg)
{
    (void)arg;
    for (;;) {
        pthread_mutex_lock(&q_lock);
        while (q_head == q_tail)
            pthread_cond_wait(&q_cond, &q_lock);
        job_t j = queue[q_head++ % QUEUE_LEN];
        pthread_mutex_unlock(&q_lock);
        pthread_mutex_lock(&incident_lock);
        responding = 1;
        pthread_mutex_unlock(&incident_lock);
        if (j.kind == JOB_ALERT)
            respond(&j);
        else
            verify_operator(&j);
        pthread_mutex_lock(&incident_lock);
        responding = 0;
        pthread_mutex_unlock(&incident_lock);
    }
    return NULL;
}

/* ---- message handler (operator console + alerts) ----------------------------- */
static void handle(void *ctx, const struct _msg_info *info, const sc_msg_t *m, sc_reply_t *r)
{
    (void)ctx;
    switch (m->hdr.type) {
    case SC_MSG_ALERT: {
        job_t j = { .kind = JOB_ALERT, .rx_ns = sc_now_ns() };
        memcpy(&j.alert, (const void *)m, sizeof j.alert);
        if (!enqueue(&j)) {                          /* the IDS keeps it and resends */
            record("DROPPED", "response queue full: alert R%u for %s refused (EBUSY)",
                   j.alert.rule, sc_node_name((sc_node_t)j.alert.suspect_node));
            r->status = EBUSY;
        }
        break;
    }
    case SC_MSG_REVOKE_ADD: {
        if (m->v[2] <= SC_NODE_NONE || m->v[2] >= SC_NODE_COUNT || m->v[0] < 0 ||
            m->v[0] >= SC_NODE_COUNT || m->v[3] < 0 || m->v[3] > 0xFFFF) {
            r->status = EINVAL;
            break;
        }
        uint16_t src = (uint16_t)m->v[0], dst = (uint16_t)m->v[2], msg = (uint16_t)m->v[3];
        /* Protection is computed over every arc the entry could match, so an
         * ANY message type cannot smuggle a cut of a control or safety arc. */
        uint16_t fl = 0;
        for (unsigned i = 0; i < sc_topology.narcs; i++) {
            const sc_topo_arc_t *ta = &sc_topology.arcs[i];
            if (ta->src == src && ta->dst == dst && (msg == SC_ANY_MSG || ta->msg == msg))
                fl |= ta->flags;
        }
        const char *reject = NULL;
        if (src == SC_ANY_NODE)
            reject = "a source node is required (type-keyed revocation needs secpol)";
        else if (dst == SC_NODE_RESP)
            reject = "the response manager's own channel cannot be revoked";
        else if (fl & SC_ARC_CONTROL)
            reject = "control-plane arc";
        else if ((fl & (SC_ARC_SAFETY_ALWAYS | SC_ARC_SAFETY_MOVING)) && !fault_inject)
            reject = "safety arc";
        if (reject != NULL) {
            record("REJECTED", "operator pid %d: %s->%s %s: %s", info->pid,
                   sc_node_name((sc_node_t)src), sc_node_name((sc_node_t)dst),
                   msg ? sc_msg_name(msg) : "ANY", reject);
            r->status = EPERM;
            break;
        }
        uint16_t plan_id = new_plan_id();
        sc_rev_entry_t e = { .src_node = src, .plan_id = plan_id, .src_type = (uint32_t)m->v[1],
                             .dst_node = dst, .msg_type = msg, .action = SC_DENY };
        pthread_mutex_lock(&table_lock);
        int rc = sc_revtab_add(table, &e);
        pthread_mutex_unlock(&table_lock);
        if (rc != 0) {
            r->status = EINVAL;
            break;
        }
        record("OPERATOR", "plan %u REVOKE %s->%s %s%s (table v%u)", plan_id,
               sc_node_name((sc_node_t)src), sc_node_name((sc_node_t)dst),
               msg ? sc_msg_name(msg) : "ANY", fl ? " [FAULT INJECTION]" : "", table_version());
        job_t j = { .kind = JOB_VERIFY_OPERATOR, .plan_id = plan_id, .rx_ns = sc_now_ns() };
        if (!enqueue(&j))
            record("DROPPED", "response queue full: operator plan %u not verified", plan_id);
        break;
    }
    case SC_MSG_REVOKE_CLEAR:
        pthread_mutex_lock(&incident_lock);
        if (responding) {
            pthread_mutex_unlock(&incident_lock);
            record("REJECTED", "operator pid %d: clear refused while a response is running", info->pid);
            r->status = EBUSY;
            break;
        }
        memset(incident, 0, sizeof incident);
        pthread_mutex_lock(&table_lock);
        sc_revtab_clear(table);
        pthread_mutex_unlock(&table_lock);
        pthread_mutex_unlock(&incident_lock);
        record("OPERATOR", "revocation table cleared (v%u)", table_version());
        break;
    case SC_MSG_RM_STATUS:
        break;
    default:
        r->status = ENOSYS;
        return;
    }
    r->v[0] = (int32_t)table_version();
    r->v[1] = (int32_t)table->count;
}

int main(int argc, char **argv)
{
    sc_server_t srv;
    int opt;

    while ((opt = getopt(argc, argv, "XK")) != -1) {
        if (opt == 'X')
            fault_inject = 1;
        else if (opt == 'K')
            kill_fault = 1;
    }
    sc_log_init(SC_NODE_RESP);
    if ((table = create_table()) == NULL) {
        sc_log("cannot create %s: %s", SC_REVTAB_SHM, strerror(errno));
        return 1;
    }
    mkdir(SC_AUDIT_DIR, 0755);                     /* exists (owned by us) under sc_launchd */
    long resumed = sc_audit_open_append(&audit, SC_AUDIT_LOG);
    if (resumed < 0) {
        sc_log("cannot open audit.log: %s", strerror(errno));
        return 1;
    }
    if (resumed > 0)
        sc_log("audit chain resumed after %ld records", resumed);
    record("START", "response manager up, table v%u%s%s", table_version(),
           fault_inject ? ", FAULT INJECTION enabled" : "",
           kill_fault ? ", TEST: every kill fails (-K)" : "");
    if (sc_server_init(&srv, SC_NODE_RESP) != 0)
        return 1;
    pthread_t tid;
    if ((errno = pthread_create(&tid, NULL, responder, NULL)) != 0) {
        sc_log("cannot start the responder thread: %s", strerror(errno));
        return 1;
    }
    sc_log("ready (revocation table %s v%u, audit.log)", SC_REVTAB_SHM, table_version());
    sc_server_run(&srv, handle, NULL);
    return 1;
}
