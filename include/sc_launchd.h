/*
 * sc_launchd.h - SAFE-CUT privilege-separated launcher (M3 hardening).
 *
 * sc_launchd runs as root (started once with su). It starts every node under
 * its own numeric uid (SC_UID_BASE + node id), writes the process registry
 * itself, pre-creates every shared-memory object owned by its only writer,
 * and keeps a dead node's pid reserved until its registry slot is cleared.
 * The operator (the uid owning the deploy directory) controls it with sc_ctl;
 * the response manager uses it as a kill broker for helpers of other uids.
 *
 * Without root it runs in an unprivileged test mode (same plumbing, no uid
 * changes) so the protocol can be tested end to end.
 */
#ifndef SC_LAUNCHD_H
#define SC_LAUNCHD_H

#include <stdint.h>

#define SC_LAUNCHD_NAME   "safecut_launchd"
#define SC_UID_BASE       2000u        /* node n runs as uid/gid 2000 + n */
#define SC_GID_VSTATE     2100u        /* writers of the vehicle state (sensor, brake) */
#define SC_STATE_DIR      "/data/var/safecut"   /* root-owned; holds the launcher and,
                                                  when privileged, the audit directory */
#define SC_AUDIT_DIR      "audit"
#define SC_AUDIT_LOG      "audit/audit.log"

/* Registry slot (shm SC_REGISTRY_SHM, one per node id). */
typedef struct {
    int32_t  pid;
    uint32_t uid;
    uint64_t start_ns;
} sc_reg_slot_t;

enum {
    SC_LD_STATUS = 0x4C01,   /* operator: is the launcher up, privileged? */
    SC_LD_START,             /* operator: start all nodes with scenario flags */
    SC_LD_STOP,              /* operator: stop all nodes */
    SC_LD_RESET_AUDIT,       /* operator: remove the audit log (fresh chain) */
    SC_LD_REGISTER,          /* operator: register the caller as OPERATOR/BENCH */
    SC_LD_KILL,              /* response manager: kill an unregistered helper */
    SC_LD_ATTACK             /* operator: run sc_attack under the TCU's uid */
};

/* Scenario flags for SC_LD_START (replace the *_ARGS of start_all.sh). */
#define SC_LDF_TCU_ATTACK  0x01u    /* sc_tcu_app -a */
#define SC_LDF_TCU_ESCAPE  0x02u    /* sc_tcu_app -e */
#define SC_LDF_AEB_ATTACK  0x04u    /* sc_aeb -a */
#define SC_LDF_IDS_MONITOR 0x08u    /* sc_ids -m */
#define SC_LDF_RESP_FAULT  0x10u    /* sc_resp_mgr -X */
#define SC_LDF_MODEM_STALL 0x20u    /* sc_modem_rm -S */
#define SC_LDF_RESP_KILLFAIL 0x40u  /* sc_resp_mgr -K (test: every kill attempt fails) */
#define SC_LDF_TCU_DETACH  0x80u    /* sc_tcu_app -E (test: helper leaves the session) */
#define SC_LDF_ALL         0xFFu

typedef struct {
    uint16_t type;
    uint16_t node;           /* REGISTER / KILL: node id */
    int32_t  pid;            /* KILL: helper pid */
    uint32_t flags;          /* START: SC_LDF_* */
    int32_t  crash_after;    /* START: sensor crash time in s (0 = none), 0..600 */
} sc_ld_msg_t;

typedef struct {
    int32_t status;          /* 0 = ok, else errno */
    int32_t value;           /* STATUS: 1 = privileged; ATTACK: probe exit code */
} sc_ld_reply_t;

/* Send a request to sc_launchd. Returns 0 and fills *rep, or an errno. */
int sc_ld_request(const sc_ld_msg_t *m, sc_ld_reply_t *rep);

#endif /* SC_LAUNCHD_H */
