/* test_guard.c - guard decision: allowlist, node identity, revocation policy. */
#include <string.h>
#include "sc_test.h"
#include "sc_guard.h"

enum { PID_TCU = 500, PID_TCU_RESTARTED = 501, PID_AEB = 600, PID_INFO = 700, PID_HELPER = 999,
       PID_ECALL = 800 };

static sc_node_t resolve(int32_t pid)
{
    switch (pid) {
    case PID_TCU: case PID_TCU_RESTARTED: return SC_NODE_TCU;
    case PID_AEB:  return SC_NODE_AEB;
    case PID_INFO: return SC_NODE_INFOTAIN;
    case PID_ECALL: return SC_NODE_ECALL;
    default:       return SC_NODE_NONE;
    }
}

static sc_revtab_t table;

static void server(sc_server_t *s, sc_node_t self, const sc_revtab_t *t)
{
    memset(s, 0, sizeof *s);
    s->self = self;
    s->guard_enabled = 1;
    s->resolve = resolve;
    s->topo = &sc_topology;
    s->revtab = t;
    s->revtab_fixed = 1;              /* tests never map shared memory */
}

static void revoke(uint16_t node, uint16_t dst, uint16_t msg)
{
    sc_rev_entry_t e = { .src_node = node, .dst_node = dst, .msg_type = msg, .action = SC_DENY };
    sc_revtab_add(&table, &e);
}

static int unregistered_sender_is_refused_as_undeclared(void)
{
    sc_server_t s;
    server(&s, SC_NODE_BRAKE, NULL);
    sc_decision_t d = sc_guard_decide(&s, PID_HELPER, 0, SC_MSG_IMMOBILIZE);
    SC_CHECK(d.action == SC_DENY && d.undeclared && d.src_node == SC_NODE_NONE);
    return 0;
}

static int only_declared_types_pass_the_allowlist(void)
{
    sc_server_t s;
    server(&s, SC_NODE_BRAKE, NULL);
    SC_CHECK(sc_guard_decide(&s, PID_TCU, 0, SC_MSG_IMMOBILIZE).action == SC_ALLOW);
    SC_CHECK(sc_guard_decide(&s, PID_TCU, 0, SC_MSG_BRAKE_STATUS).action == SC_ALLOW);
    sc_decision_t d = sc_guard_decide(&s, PID_TCU, 0, SC_MSG_BRAKE_REQ);   /* not declared */
    SC_CHECK(d.action == SC_DENY && d.undeclared && d.src_node == SC_NODE_TCU);
    SC_CHECK(sc_guard_decide(&s, PID_INFO, 0, SC_MSG_IMMOBILIZE).undeclared);
    SC_CHECK(sc_guard_decide(&s, PID_AEB, 0, SC_MSG_BRAKE_REQ).safety);
    return 0;
}

static int node_keyed_revocation_survives_a_new_pid(void)
{
    sc_server_t s;
    sc_revtab_init(&table);
    revoke(SC_NODE_TCU, SC_NODE_BRAKE, SC_MSG_IMMOBILIZE);
    server(&s, SC_NODE_BRAKE, &table);
    sc_decision_t d1 = sc_guard_decide(&s, PID_TCU, 0, SC_MSG_IMMOBILIZE);
    sc_decision_t d2 = sc_guard_decide(&s, PID_TCU_RESTARTED, 0, SC_MSG_IMMOBILIZE);
    SC_CHECK(d1.action == SC_DENY && !d1.undeclared);
    SC_CHECK(d2.action == SC_DENY && !d2.undeclared);
    SC_CHECK(sc_guard_decide(&s, PID_TCU, 0, SC_MSG_BRAKE_STATUS).action == SC_ALLOW);
    SC_CHECK(sc_guard_decide(&s, PID_AEB, 0, SC_MSG_BRAKE_REQ).action == SC_ALLOW);
    return 0;
}

static int safety_arc_is_only_cut_by_an_explicit_entry(void)
{
    sc_server_t s;
    sc_revtab_init(&table);
    revoke(SC_NODE_AEB, SC_NODE_BRAKE, SC_ANY_MSG);
    server(&s, SC_NODE_BRAKE, &table);
    SC_CHECK(sc_guard_decide(&s, PID_AEB, 0, SC_MSG_BRAKE_REQ).action == SC_ALLOW);
    revoke(SC_NODE_AEB, SC_NODE_BRAKE, SC_MSG_BRAKE_REQ);
    SC_CHECK(sc_guard_decide(&s, PID_AEB, 0, SC_MSG_BRAKE_REQ).action == SC_DENY);
    return 0;
}

static sc_node_t resolve_ids(int32_t pid)
{
    return pid == 42 ? SC_NODE_IDS : SC_NODE_NONE;
}

static int control_arcs_are_never_revocable(void)
{
    sc_server_t s;
    sc_revtab_init(&table);
    revoke(SC_NODE_IDS, SC_NODE_RESP, SC_ANY_MSG);
    revoke(SC_NODE_IDS, SC_NODE_RESP, SC_MSG_ALERT);
    server(&s, SC_NODE_RESP, &table);
    s.resolve = resolve_ids;
    SC_CHECK(sc_guard_decide(&s, 42, 0, SC_MSG_ALERT).action == SC_ALLOW);
    return 0;
}

/* Always-on safety arcs (eCall) can never be cut, whatever the table says:
 * not even a compromised response manager, the table's only writer, can
 * silence an emergency call. */
static int always_on_safety_arcs_are_never_revocable(void)
{
    sc_server_t s;
    sc_revtab_init(&table);
    revoke(SC_NODE_ECALL, SC_NODE_MODEM, SC_MSG_ECALL_TRIGGER);
    revoke(SC_NODE_ECALL, SC_NODE_MODEM, SC_MSG_GNSS_GET);
    revoke(SC_NODE_ECALL, SC_NODE_MODEM, SC_ANY_MSG);
    server(&s, SC_NODE_MODEM, &table);
    SC_CHECK(sc_guard_decide(&s, PID_ECALL, 0, SC_MSG_ECALL_TRIGGER).action == SC_ALLOW);
    SC_CHECK(sc_guard_decide(&s, PID_ECALL, 0, SC_MSG_GNSS_GET).action == SC_ALLOW);
    return 0;
}

static int corrupt_table_keeps_safety_arcs_only(void)
{
    sc_server_t s;
    static sc_revtab_t corrupt;                      /* magic == 0 */
    server(&s, SC_NODE_BRAKE, &corrupt);
    SC_CHECK(sc_guard_decide(&s, PID_AEB, 0, SC_MSG_BRAKE_REQ).action == SC_ALLOW);
    SC_CHECK(sc_guard_decide(&s, PID_TCU, 0, SC_MSG_BRAKE_STATUS).action == SC_DENY);
    return 0;
}

static int disabled_guard_allows_everything(void)
{
    sc_server_t s;
    server(&s, SC_NODE_BRAKE, NULL);
    s.guard_enabled = 0;
    SC_CHECK(sc_guard_decide(&s, PID_HELPER, 0, SC_MSG_IMMOBILIZE).action == SC_ALLOW);
    return 0;
}

int main(void)
{
    SC_RUN(unregistered_sender_is_refused_as_undeclared);
    SC_RUN(only_declared_types_pass_the_allowlist);
    SC_RUN(node_keyed_revocation_survives_a_new_pid);
    SC_RUN(safety_arc_is_only_cut_by_an_explicit_entry);
    SC_RUN(control_arcs_are_never_revocable);
    SC_RUN(always_on_safety_arcs_are_never_revocable);
    SC_RUN(corrupt_table_keeps_safety_arcs_only);
    SC_RUN(disabled_guard_allows_everything);
    return SC_SUMMARY();
}
