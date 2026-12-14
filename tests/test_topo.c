/* test_topo.c - generated topology tables (allowlist + planner input). */
#include "sc_test.h"
#include "sc_topo.h"

static const sc_topo_t *T = &sc_topology;

static int arc_flags(uint16_t s, uint16_t d, uint16_t m)
{
    int i = sc_topo_find(T, s, d, m);
    return i < 0 ? -1 : (int)T->arcs[i].flags;
}

static int declared_arcs_are_found_and_others_are_not(void)
{
    for (unsigned i = 0; i < T->narcs; i++)
        SC_CHECK(sc_topo_find(T, T->arcs[i].src, T->arcs[i].dst, T->arcs[i].msg) == (int)i);
    SC_CHECK(sc_topo_find(T, SC_NODE_TCU, SC_NODE_BRAKE, SC_MSG_BRAKE_REQ) == -1);
    SC_CHECK(sc_topo_find(T, SC_NODE_NONE, SC_NODE_BRAKE, SC_MSG_IMMOBILIZE) == -1);
    SC_CHECK(sc_topo_find(T, SC_NODE_INFOTAIN, SC_NODE_BRAKE, SC_MSG_IMMOBILIZE) == -1);
    return 0;
}

static int no_duplicate_arcs(void)
{
    for (unsigned i = 0; i < T->narcs; i++)
        for (unsigned j = i + 1; j < T->narcs; j++)
            SC_CHECK(!(T->arcs[i].src == T->arcs[j].src && T->arcs[i].dst == T->arcs[j].dst &&
                       T->arcs[i].msg == T->arcs[j].msg));
    return 0;
}

static int safety_and_control_flags(void)
{
    SC_CHECK(arc_flags(SC_NODE_AEB, SC_NODE_BRAKE, SC_MSG_BRAKE_REQ) == SC_ARC_SAFETY_MOVING);
    SC_CHECK(arc_flags(SC_NODE_SENSOR, SC_NODE_AEB, SC_MSG_SENSOR_FRAME) ==
             (SC_ARC_SAFETY_MOVING | SC_ARC_PERIODIC));
    SC_CHECK(arc_flags(SC_NODE_SENSOR, SC_NODE_ECALL, SC_MSG_CRASH) == SC_ARC_SAFETY_ALWAYS);
    SC_CHECK(arc_flags(SC_NODE_ECALL, SC_NODE_MODEM, SC_MSG_ECALL_TRIGGER) == SC_ARC_SAFETY_ALWAYS);
    SC_CHECK(arc_flags(SC_NODE_TCU, SC_NODE_BRAKE, SC_MSG_IMMOBILIZE) == 0);
    SC_CHECK(arc_flags(SC_NODE_RESP, SC_NODE_BRAKE, SC_MSG_MRM_ENGAGE) == SC_ARC_CONTROL);
    SC_CHECK(arc_flags(SC_NODE_IDS, SC_NODE_RESP, SC_MSG_ALERT) == SC_ARC_CONTROL);
    return 0;
}

static int every_chain_arc_is_flagged_safety(void)
{
    SC_CHECK(T->nchains == 3);
    for (unsigned c = 0; c < T->nchains; c++)
        for (unsigned k = 0; k < T->chains[c].narcs; k++) {
            uint16_t f = T->arcs[T->chains[c].arcs[k]].flags;
            SC_CHECK(f & (SC_ARC_SAFETY_ALWAYS | SC_ARC_SAFETY_MOVING));
        }
    return 0;
}

static int goals_and_induces_present(void)
{
    SC_CHECK(T->ngoals == 4);
    SC_CHECK(T->ninduces == 4);
    return 0;
}

int main(void)
{
    SC_RUN(declared_arcs_are_found_and_others_are_not);
    SC_RUN(no_duplicate_arcs);
    SC_RUN(safety_and_control_flags);
    SC_RUN(every_chain_arc_is_flagged_safety);
    SC_RUN(goals_and_induces_present);
    return SC_SUMMARY();
}
