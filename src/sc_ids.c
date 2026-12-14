/* sc_ids.c - intrusion detection over guard telemetry (M2).
 *
 * Polls every guard's telemetry every 20 ms and raises ALERTs to the response
 * manager. Detection is deliberately simple and explainable; SAFE-CUT's
 * contribution is the response, not the detector.
 *   R1 CONTEXT    IMMOBILIZE accepted while the vehicle moves.
 *   R2 UNDECLARED a sender was refused by the allowlist (unregistered pid or
 *                 undeclared type); attributed to the node owning its session.
 *   R3 INDUCTION  AEB issues more BRAKE_REQ than SENSOR_FRAMEs it received
 *                 (+5) within 1 s: output not explained by its input.
 *   R4 REGISTRY   a node's registry slot was rebound while the old pid lives.
 * -m: monitor only (log, never alert) - used by the M1 regression check.
 */
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include "sc_common.h"
#include "sc_guard.h"

#define POLL_MS        20
#define REALERT_NS     (1000ull * 1000000ull)
#define R3_WINDOW_NS   (1000ull * 1000000ull)
#define R3_SLACK       5u

static const sc_node_t servers[] = { SC_NODE_AEB, SC_NODE_BRAKE, SC_NODE_STEER,
                                     SC_NODE_MODEM, SC_NODE_ECALL, SC_NODE_RESP };
#define NSERVERS (sizeof servers / sizeof servers[0])

typedef struct {
    int32_t  pid;
    uint16_t msg;
    uint32_t accepted, denied, undeclared;
} seen_t;

static const sc_tel_t *tel[NSERVERS];
static int32_t tel_pid[NSERVERS];
static seen_t seen[NSERVERS][SC_TEL_MAX_FLOWS];
static int monitor_only;
static int coid_resp = -1;
static uint64_t last_alert_ns[8][SC_NODE_COUNT];
static int32_t  last_alert_pid[8][SC_NODE_COUNT];

static const sc_tel_t *map_tel(sc_node_t node)
{
    char name[64];
    snprintf(name, sizeof name, SC_TEL_SHM_FMT, sc_node_name(node));
    int fd = shm_open(name, O_RDONLY, 0);
    struct stat st;
    if (fd == -1)
        return NULL;
    if (fstat(fd, &st) == -1 || st.st_size < (off_t)sizeof(sc_tel_t)) {
        close(fd);                                  /* not sized yet: would SIGBUS */
        return NULL;
    }
    const sc_tel_t *t = mmap(NULL, sizeof *t, PROT_READ, MAP_SHARED, fd, 0);
    close(fd);
    return t == MAP_FAILED ? NULL : t;
}

/* Returns 0 when the alert was delivered (or is a repeat within the rate
 * limit, or the IDS only monitors); otherwise the delivery error, and the
 * caller keeps its evidence so the alert is raised again on the next poll. */
static int alert(sc_rule_t rule, uint16_t suspect, int32_t pid, uint16_t target, uint16_t msg,
                 uint32_t count, uint64_t evidence_ns)
{
    uint64_t now = sc_now_ns();
    /* One alert per (rule, suspect) per second; a NEW pid for the same
     * suspect (e.g. another helper) is reported at once. */
    if (suspect < SC_NODE_COUNT && now - last_alert_ns[rule][suspect] < REALERT_NS &&
        last_alert_pid[rule][suspect] == pid)
        return 0;

    sc_log("ALERT R%d suspect=%s pid=%d %s@%s count=%u (detected %.1f ms after evidence)",
           rule, sc_node_name((sc_node_t)suspect), pid, sc_msg_name(msg),
           sc_node_name((sc_node_t)target), count, (double)(now - evidence_ns) / 1e6);
    if (monitor_only) {
        if (suspect < SC_NODE_COUNT) {
            last_alert_ns[rule][suspect] = now;
            last_alert_pid[rule][suspect] = pid;
        }
        return 0;
    }
    sc_alert_t a;
    memset(&a, 0, sizeof a);
    a.hdr.type = SC_MSG_ALERT;
    a.hdr.ts_ns = now;
    a.rule = (uint16_t)rule;
    a.suspect_node = suspect;
    a.suspect_pid = pid;
    a.target_node = target;
    a.msg_type = msg;
    a.count = count;
    a.evidence_ns = evidence_ns;
    if (coid_resp == -1)
        coid_resp = sc_connect(SC_NODE_RESP, 0);
    int err = coid_resp == -1 ? ENOTCONN : sc_send_raw(coid_resp, &a, sizeof a, NULL);
    if (err == ESRCH || err == EBADF || err == ENOTCONN) {
        if (coid_resp != -1)
            ConnectDetach(coid_resp);
        coid_resp = -1;
    }
    if (err) {
        sc_log("ALERT delivery failed: %s (kept; raised again)", strerror(err));
        return err;
    }
    if (suspect < SC_NODE_COUNT) {                   /* rate limit only what was delivered */
        last_alert_ns[rule][suspect] = now;
        last_alert_pid[rule][suspect] = pid;
    }
    return 0;
}

static int moving(void)
{
    sc_vstate_t *vs = sc_vstate_map();
    return vs == NULL || vs->magic != SC_VSTATE_MAGIC ||
           __atomic_load_n(&vs->speed_cms, __ATOMIC_ACQUIRE) > 0;
}

static void scan_flows(unsigned s)
{
    const sc_tel_t *t = tel[s];
    uint32_t n = __atomic_load_n(&t->nflows, __ATOMIC_ACQUIRE);
    for (uint32_t i = 0; i < n && i < SC_TEL_MAX_FLOWS; i++) {
        const sc_tel_flow_t *f = &t->flows[i];
        seen_t *w = &seen[s][i];
        uint16_t msg = __atomic_load_n(&f->msg_type, __ATOMIC_ACQUIRE);
        if (w->pid != f->src_pid || w->msg != msg) {   /* slot (re)assigned */
            memset(w, 0, sizeof *w);
            w->pid = f->src_pid;
            w->msg = msg;
        }
        uint64_t ev = __atomic_load_n(&f->last_ns, __ATOMIC_ACQUIRE);
        /* Snapshot the counters; advance a watermark only once its alert was
         * delivered, so a lost alert is raised again (never silently consumed). */
        uint32_t und = f->denied_undeclared, acc = f->accepted, den = f->denied;
        int ok_und = 1, ok_acc = 1;
        if (und > w->undeclared)
            ok_und = alert(SC_RULE_UNDECLARED, f->attrib_node, f->src_pid, (uint16_t)t->node, msg,
                           und - w->undeclared, ev) == 0;
        /* R1 only for a sender that really is the registered node and owns
         * the declared arc (telemetry fields alone are not trusted). */
        if (msg == SC_MSG_IMMOBILIZE && acc > w->accepted && moving() &&
            sc_pid_node(f->src_pid) == (sc_node_t)f->src_node &&
            sc_topo_find(&sc_topology, f->src_node, (uint16_t)t->node, msg) >= 0)
            ok_acc = alert(SC_RULE_CONTEXT, f->src_node, f->src_pid, (uint16_t)t->node, msg,
                           acc - w->accepted, ev) == 0;
        if (den > w->denied)
            sc_log("refused %u x %s from %s at %s (revoked)", den - w->denied,
                   sc_msg_name(msg), sc_node_name((sc_node_t)f->src_node),
                   sc_node_name((sc_node_t)t->node));
        if (ok_acc)
            w->accepted = acc;
        w->denied = den;
        if (ok_und)
            w->undeclared = und;
    }
}

static uint32_t accepted_from(sc_node_t server, sc_node_t client, uint16_t msg, uint64_t *last)
{
    uint32_t total = 0;
    for (unsigned s = 0; s < NSERVERS; s++) {
        if (servers[s] != server || tel[s] == NULL)
            continue;
        uint32_t n = __atomic_load_n(&tel[s]->nflows, __ATOMIC_ACQUIRE);
        for (uint32_t i = 0; i < n && i < SC_TEL_MAX_FLOWS; i++) {
            const sc_tel_flow_t *f = &tel[s]->flows[i];
            if (f->src_node == client && f->msg_type == msg) {
                total += f->accepted;
                if (last && f->last_ns > *last)
                    *last = f->last_ns;
            }
        }
    }
    return total;
}

/* R3: the AEB's BRAKE_REQ output must be explained by its SENSOR_FRAME input. */
static void check_induction(void)
{
    static uint64_t window_start;
    static uint32_t out0, in0;
    uint64_t now = sc_now_ns(), last = 0;
    uint32_t out = accepted_from(SC_NODE_BRAKE, SC_NODE_AEB, SC_MSG_BRAKE_REQ, &last);
    uint32_t in = accepted_from(SC_NODE_AEB, SC_NODE_SENSOR, SC_MSG_SENSOR_FRAME, NULL);
    if (window_start == 0 || out < out0 || in < in0) {
        window_start = now;
        out0 = out;
        in0 = in;
        return;
    }
    if (out - out0 > in - in0 + R3_SLACK) {
        alert(SC_RULE_INDUCTION, SC_NODE_AEB, sc_node_pid(SC_NODE_AEB), SC_NODE_BRAKE,
              SC_MSG_BRAKE_REQ, out - out0, last);
        window_start = 0;
    } else if (now - window_start >= R3_WINDOW_NS) {
        window_start = 0;
    }
}

/* R4: a registry slot that changes pid while the previous pid is still alive. */
static void check_registry(void)
{
    static int32_t known[SC_NODE_COUNT];
    for (int n = SC_NODE_NONE + 1; n < SC_NODE_COUNT; n++) {
        if (n == SC_NODE_OPERATOR || n == SC_NODE_BENCH)
            continue;                          /* short-lived tools */
        pid_t pid = sc_node_pid((sc_node_t)n);
        if (pid <= 0)
            continue;
        if (known[n] > 0 && known[n] != pid && (kill(known[n], 0) == 0 || errno == EPERM))
            alert(SC_RULE_REGISTRY, (uint16_t)n, known[n], (uint16_t)n, 0, 1, sc_now_ns());
        known[n] = pid;
    }
}

int main(int argc, char **argv)
{
    int opt;
    while ((opt = getopt(argc, argv, "m")) != -1)
        if (opt == 'm')
            monitor_only = 1;
    sc_log_init(SC_NODE_IDS);
    sc_log("ready (%u guards, %d ms poll%s)", (unsigned)NSERVERS, POLL_MS,
           monitor_only ? ", monitor only" : "");
    for (;;) {
        for (unsigned s = 0; s < NSERVERS; s++) {
            if (tel[s] == NULL && (tel[s] = map_tel(servers[s])) == NULL)
                continue;
            if (__atomic_load_n(&tel[s]->magic, __ATOMIC_ACQUIRE) != SC_TEL_MAGIC)
                continue;
            if (tel[s]->pid != tel_pid[s]) {        /* guard (re)started */
                tel_pid[s] = tel[s]->pid;
                memset(seen[s], 0, sizeof seen[s]);
            }
            scan_flows(s);
        }
        check_induction();
        check_registry();
        sc_sleep_ms(POLL_MS);
    }
}
