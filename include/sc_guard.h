/*
 * sc_guard.h - server-side enforcement point.
 *
 * Every SAFE-CUT server runs its receive loop through the guard. For each
 * message the guard takes the sender pid the KERNEL reports (_msg_info) -
 * never anything the client wrote - resolves it to the node it is registered
 * as, and decides:
 *
 *   1. allowlist: (sender node, this server, type) must be declared in the
 *      generated topology. Unregistered senders and undeclared types are
 *      refused (default deny) - this also stops helper processes spawned by
 *      a compromised node, whose pids are not registered.
 *   2. revocation table: node-keyed entries written by the response manager.
 *      A safety arc is only cut by an entry naming its exact message type.
 *      Table not yet published -> allow; table corrupt -> keep safety arcs,
 *      refuse the rest.
 *
 * Refusals are MsgError(EPERM). Servers run a pool of receive threads so one
 * slow request cannot hold every client.
 */
#ifndef SC_GUARD_H
#define SC_GUARD_H

#include <pthread.h>
#include <stdint.h>
#include <sys/neutrino.h>
#include <sys/dispatch.h>
#include "sc_proto.h"
#include "sc_revtab.h"
#include "sc_topo.h"

#define SC_TEL_MAX_FLOWS   32u
#define SC_TEL_MAGIC       0x5343544Du /* "SCTM" (M2 layout) */
#define SC_SERVER_THREADS  4u
#define SC_MAX_INFLIGHT    8

/* Per (sender pid, message type) counters, written by the guard. */
typedef struct {
    int32_t  src_pid;
    uint16_t src_node;          /* registered node; SC_NODE_NONE if unregistered */
    uint16_t attrib_node;       /* unregistered sender: node owning its session */
    uint16_t msg_type;          /* 0 = aggregate of allowlist refusals */
    uint16_t _pad;
    uint32_t accepted;
    uint32_t denied;            /* refused by a revocation */
    uint32_t denied_undeclared; /* refused by the allowlist */
    uint64_t first_ns;
    uint64_t last_ns;           /* last message of any outcome */
} sc_tel_flow_t;

/* Telemetry object /safecut_tel_<node>; read by sc_ids, sc_resp_mgr, tools. */
typedef struct {
    uint32_t      magic;
    uint32_t      node;           /* sc_node_t of the server */
    int32_t       pid;
    uint32_t      table_version;  /* last revocation-table version applied (ACK) */
    uint64_t      ack_ns;         /* when table_version last changed */
    uint64_t      guard_calls;
    uint64_t      guard_cycles;   /* ClockCycles() spent inside the guard decision */
    uint32_t      nflows;
    uint32_t      dropped_flows;  /* flows not recorded because the array was full */
    uint32_t      denied_undeclared;
    uint32_t      _pad;
    sc_tel_flow_t flows[SC_TEL_MAX_FLOWS];
} sc_tel_t;

/* Handler for an accepted message. msg points to a buffer large enough for
 * any SAFE-CUT message (e.g. sc_alert_t for ALERT). Fill *reply. */
typedef void (*sc_handler_t)(void *ctx, const struct _msg_info *info,
                             const sc_msg_t *msg, sc_reply_t *reply);
typedef sc_node_t (*sc_resolver_t)(int32_t pid);

typedef struct {
    uint32_t  action;       /* sc_action_t: SC_ALLOW or SC_DENY */
    uint16_t  src_node;
    uint8_t   undeclared;   /* refused by the allowlist */
    uint8_t   safety;       /* the arc is on a safety chain */
} sc_decision_t;

typedef struct {
    sc_node_t           self;
    name_attach_t      *attach;
    const sc_revtab_t  *revtab;          /* NULL until resp_mgr publishes it */
    int                 revtab_fixed;    /* tests: never (re)map the table */
    int                 guard_enabled;   /* 0 only for the benchmark baseline */
    const sc_topo_t    *topo;
    sc_resolver_t       resolve;         /* pid -> node (process registry) */
    sc_tel_t           *tel;
    uint64_t            next_map_attempt_ns;
    unsigned            nthreads;        /* receive threads */
    int                 serialize_handlers; /* 1: one handler at a time */
    pthread_mutex_t     map_lock, tel_lock, handler_lock;
    sc_handler_t        handler;
    void               *ctx;
    rcvid_t             inflight[SC_MAX_INFLIGHT]; /* requests being handled */
} sc_server_t;

/* Create the server channel (name_attach) and its telemetry object. */
int  sc_server_init(sc_server_t *srv, sc_node_t self);

/* Start nthreads-1 extra receive threads and run the loop; never returns
 * unless the channel fails. */
void sc_server_run(sc_server_t *srv, sc_handler_t handler, void *ctx);

/* Pure decision function (exposed for tests and the benchmark). */
sc_decision_t sc_guard_decide(sc_server_t *srv, int32_t pid, uint32_t type_id, uint16_t msg_type);

#endif /* SC_GUARD_H */
