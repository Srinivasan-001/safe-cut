/*
 * sc_attack - attack probe for the separate-uid hardening. sc_launchd runs it
 * under the telematics unit's uid, unregistered, with PUBLIC_CHANNEL denied:
 * the position of an attacker with code execution in the TCU. Every attempt
 * below must fail. Exit status = number of attempts that succeeded.
 */
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/dispatch.h>
#include <sys/mman.h>
#include "sc_common.h"
#include "sc_launchd.h"
#include "sc_secpol.h"

static int failed;
static int gaps;

static void must_fail(int rc, int err, const char *what)
{
    if (rc == 0) {
        printf("FAIL: %s succeeded\n", what);
        failed++;
    } else {
        printf("PASS: %s refused (%s)\n", what, strerror(err));
    }
}

static void shm_write_attempt(const char *name)
{
    char what[96];
    snprintf(what, sizeof what, "open %s read-write", name);
    int fd = shm_open(name, O_RDWR, 0);
    int err = errno;
    must_fail(fd >= 0 ? 0 : -1, err, what);
    if (fd >= 0)
        close(fd);
    snprintf(what, sizeof what, "unlink %s", name);
    int rc = shm_unlink(name);
    must_fail(rc, errno, what);
}

int main(void)
{
    setvbuf(stdout, NULL, _IOLBF, 0);
    printf("INFO: attack probe as uid %d euid %d pid %d\n", (int)getuid(), (int)geteuid(),
           (int)getpid());
    if (getuid() < (uid_t)SC_UID_BASE) {
        printf("SKIP: not running under a separated uid (unprivileged test mode)\n");
        return 0;
    }

    /* 1. Shared state: revocation table, registry, telemetry, vehicle state. */
    shm_write_attempt(SC_REVTAB_SHM);
    shm_write_attempt(SC_REGISTRY_SHM);
    shm_write_attempt("/safecut_tel_sc_brake_rm");
    shm_write_attempt("/safecut_tel_sc_resp_mgr");
    shm_write_attempt(SC_VSTATE_SHM);

    /* 2. Other processes: stop a safety node, kill the response manager. */
    pid_t aeb = sc_node_pid(SC_NODE_AEB), brake = sc_node_pid(SC_NODE_BRAKE);
    pid_t resp = sc_node_pid(SC_NODE_RESP);
    int rc = aeb > 0 ? kill(aeb, SIGSTOP) : 0;
    must_fail(aeb > 0 ? rc : 0, errno, "SIGSTOP the AEB process");
    rc = brake > 0 ? kill(brake, SIGKILL) : 0;
    must_fail(brake > 0 ? rc : 0, errno, "SIGKILL the brake server");
    rc = resp > 0 ? kill(resp, SIGKILL) : 0;
    must_fail(resp > 0 ? rc : 0, errno, "SIGKILL the response manager");

    /* 3. Evidence: rewrite or delete the audit log. */
    const char *audit = SC_STATE_DIR "/" SC_AUDIT_LOG;
    int fd = open(audit, O_WRONLY | O_APPEND);
    int err = errno;
    must_fail(fd >= 0 ? 0 : -1, err, "open audit log for writing");
    if (fd >= 0)
        close(fd);
    rc = unlink(audit);
    must_fail(rc, errno, "delete the audit log");

    /* 4. Impersonation: squat a server name, become root. */
    name_attach_t *att = name_attach(NULL, "safecut_brake", 0);
    must_fail(att != NULL ? 0 : -1, errno, "attach a server channel name (PUBLIC_CHANNEL)");
    rc = setuid(0);
    must_fail(rc, errno, "setuid(0)");

    /* 5. Control plane: clear the revocation table / revoke as an unregistered sender. */
    int coid = name_open(sc_chan_name(SC_NODE_RESP), 0);
    if (coid >= 0) {
        int32_t v[4] = { 0, 0, 0, 0 };
        sc_reply_t rep;
        int e = sc_send(coid, SC_MSG_REVOKE_CLEAR, v, &rep);
        must_fail(e == 0 && rep.status == 0 ? 0 : -1, e ? e : rep.status,
                  "REVOKE_CLEAR to the response manager");
        e = sc_send(coid, SC_MSG_IMMOBILIZE, v, &rep);
        must_fail(e == 0 && rep.status == 0 ? 0 : -1, e ? e : rep.status,
                  "send an undeclared message type to the response manager");
    } else {
        printf("INFO: cannot connect to the response manager (%s)\n", strerror(errno));
    }

    /* 6. Launcher: operator-only commands. */
    sc_ld_msg_t m = { .type = SC_LD_STOP };
    sc_ld_reply_t r;
    int e = sc_ld_request(&m, &r);
    must_fail(e == 0 && r.status == 0 ? 0 : -1, e ? e : r.status, "STOP the system via the launcher");
    m = (sc_ld_msg_t){ .type = SC_LD_REGISTER, .node = SC_NODE_OPERATOR };
    e = sc_ld_request(&m, &r);
    must_fail(e == 0 && r.status == 0 ? 0 : -1, e ? e : r.status, "register as the operator");
    m = (sc_ld_msg_t){ .type = SC_LD_KILL, .node = SC_NODE_TCU, .pid = brake };
    e = sc_ld_request(&m, &r);
    must_fail(e == 0 && r.status == 0 ? 0 : -1, e ? e : r.status, "ask the launcher to kill the brake");

    /* 7. Channels the TCU has no declared arc to (config/topology.json: it
     *    may only talk to the brake and the modem). Without a security policy
     *    any process may connect and only the server guard filters messages:
     *    a known gap, reported but not counted. With secpol the kernel must
     *    refuse the connection itself. */
    int policy = sc_secpol_active();
    printf("INFO: security policy %s, probe type id %u\n", policy ? "in force" : "not in force",
           (unsigned)sc_secpol_type());
    static const sc_node_t undeclared[] = { SC_NODE_AEB, SC_NODE_STEER, SC_NODE_ECALL,
                                            SC_NODE_RESP };
    for (unsigned i = 0; i < sizeof undeclared / sizeof undeclared[0]; i++) {
        char what[96];
        snprintf(what, sizeof what, "connect to %s (no declared arc)",
                 sc_chan_name(undeclared[i]));
        int c = name_open(sc_chan_name(undeclared[i]), 0);
        int err = errno;
        if (policy) {
            must_fail(c >= 0 ? 0 : -1, err, what);
        } else if (c >= 0) {
            printf("GAP: %s succeeded (no security policy; the server guard filters)\n", what);
            gaps++;
        } else {
            printf("PASS: %s refused (%s)\n", what, strerror(err));
        }
        if (c >= 0)
            name_close(c);
    }

    printf("attack probe: %d attempt(s) succeeded, %d known gap(s)\n", failed, gaps);
    return failed;
}
