/* test_plan.c - SAFE-CUT min-cut response planner. */
#include <string.h>
#include "sc_test.h"
#include "sc_plan.h"

static sc_plan_ws_t ws;
static const sc_topo_t *T = &sc_topology;

static int cut_has(const sc_topo_t *t, const sc_plan_t *p, uint16_t s, uint16_t d, uint16_t m)
{
    for (unsigned i = 0; i < p->ncut; i++) {
        const sc_topo_arc_t *a = &t->arcs[p->cut[i]];
        if (a->src == s && a->dst == d && a->msg == m)
            return 1;
    }
    return 0;
}

static int tcu_compromise_cuts_only_immobilize(void)
{
    sc_plan_t p;
    SC_CHECK(sc_plan_compute(&ws, T, SC_NODE_TCU, 1, NULL, &p) == SC_PLAN_CUT);
    SC_CHECK(p.ncut == 1);
    SC_CHECK(cut_has(T, &p, SC_NODE_TCU, SC_NODE_BRAKE, SC_MSG_IMMOBILIZE));
    SC_CHECK(p.cost == 10 * ((int64_t)T->narcs + 1) + 1);
    return 0;
}

static int infotainment_compromise_needs_no_cut(void)
{
    sc_plan_t p;
    SC_CHECK(sc_plan_compute(&ws, T, SC_NODE_INFOTAIN, 1, NULL, &p) == SC_PLAN_NOOP);
    SC_CHECK(p.ncut == 0);
    return 0;
}

static int safety_node_compromise_while_moving_is_conflict(void)
{
    sc_plan_t p;
    SC_CHECK(sc_plan_compute(&ws, T, SC_NODE_AEB, 1, NULL, &p) == SC_PLAN_CONFLICT);
    SC_CHECK(p.conflict_arc >= 0);
    SC_CHECK(T->arcs[p.conflict_arc].src == SC_NODE_AEB);
    SC_CHECK(sc_plan_compute(&ws, T, SC_NODE_SENSOR, 1, NULL, &p) == SC_PLAN_CONFLICT);
    SC_CHECK(sc_plan_compute(&ws, T, SC_NODE_ECALL, 1, NULL, &p) == SC_PLAN_CONFLICT);
    return 0;
}

static int aeb_compromise_at_standstill_is_cuttable(void)
{
    sc_plan_t p;
    SC_CHECK(sc_plan_compute(&ws, T, SC_NODE_AEB, 0, NULL, &p) == SC_PLAN_CUT);
    SC_CHECK(p.ncut == 2);
    SC_CHECK(cut_has(T, &p, SC_NODE_AEB, SC_NODE_BRAKE, SC_MSG_BRAKE_REQ));
    SC_CHECK(cut_has(T, &p, SC_NODE_AEB, SC_NODE_STEER, SC_MSG_STEER_REQ));
    return 0;
}

static int sensor_at_standstill_still_conflicts_because_of_ecall(void)
{
    sc_plan_t p;
    SC_CHECK(sc_plan_compute(&ws, T, SC_NODE_SENSOR, 0, NULL, &p) == SC_PLAN_CONFLICT);
    SC_CHECK(T->arcs[p.conflict_arc].msg == SC_MSG_CRASH);
    return 0;
}

static int compromised_actuator_is_conflict(void)
{
    sc_plan_t p;
    SC_CHECK(sc_plan_compute(&ws, T, SC_NODE_BRAKE, 1, NULL, &p) == SC_PLAN_CONFLICT);
    SC_CHECK(p.conflict_arc == -1);       /* the goal itself is compromised */
    return 0;
}

static int extra_goal_from_alert_is_honoured(void)
{
    sc_plan_t p;
    sc_topo_port_t g = { SC_NODE_MODEM, SC_MSG_DATA_UPLINK };
    SC_CHECK(sc_plan_compute(&ws, T, SC_NODE_TCU, 1, &g, &p) == SC_PLAN_CUT);
    SC_CHECK(p.ncut == 2);
    SC_CHECK(cut_has(T, &p, SC_NODE_TCU, SC_NODE_MODEM, SC_MSG_DATA_UPLINK));
    SC_CHECK(cut_has(T, &p, SC_NODE_TCU, SC_NODE_BRAKE, SC_MSG_IMMOBILIZE));
    return 0;
}

/* --- small synthetic topologies -------------------------------------------- */
enum { A = 1, B = 2, C = 3, X = 0x1001, Y = 0x1002 };

static int cut_moves_downstream_through_induction(void)
{
    static const sc_topo_arc_t arcs[] = { { A, B, X, 0, 100 }, { B, C, Y, 0, 1 } };
    static const sc_topo_induce_t ind[] = { { B, X, C, Y } };
    static const sc_topo_port_t goals[] = { { C, Y } };
    const sc_topo_t t = { arcs, 2, ind, 1, goals, 1, NULL, 0 };
    sc_plan_t p;
    SC_CHECK(sc_plan_compute(&ws, &t, A, 1, NULL, &p) == SC_PLAN_CUT);
    SC_CHECK(p.ncut == 1 && p.cut[0] == 1);           /* B->C Y, not the costly A->B */
    return 0;
}

static int equal_cost_alternatives_are_deterministic_and_order_independent(void)
{
    /* Two equal-cost cuts: {A->B} or {B->C}. The planner must always pick the
     * cut closest to the attacker, whatever the arc order. */
    static const sc_topo_arc_t f[] = { { A, B, X, 0, 5 }, { B, C, Y, 0, 5 } };
    static const sc_topo_arc_t r[] = { { B, C, Y, 0, 5 }, { A, B, X, 0, 5 } };
    static const sc_topo_induce_t ind[] = { { B, X, C, Y } };
    static const sc_topo_port_t goals[] = { { C, Y } };
    const sc_topo_t tf = { f, 2, ind, 1, goals, 1, NULL, 0 };
    const sc_topo_t tr = { r, 2, ind, 1, goals, 1, NULL, 0 };
    sc_plan_t p, q;
    SC_CHECK(sc_plan_compute(&ws, &tf, A, 1, NULL, &p) == SC_PLAN_CUT);
    for (int i = 0; i < 100; i++) {
        SC_CHECK(sc_plan_compute(&ws, &tf, A, 1, NULL, &q) == SC_PLAN_CUT);
        SC_CHECK(memcmp(&p, &q, sizeof p) == 0);
    }
    SC_CHECK(sc_plan_compute(&ws, &tr, A, 1, NULL, &q) == SC_PLAN_CUT);
    SC_CHECK(p.ncut == 1 && q.ncut == 1);
    SC_CHECK(f[p.cut[0]].src == A && r[q.cut[0]].src == A);
    return 0;
}

static int rejects_graphs_larger_than_the_vertex_limit(void)
{
    static sc_topo_arc_t arcs[SC_PLAN_MAX_V];
    static const sc_topo_port_t goals[] = { { B, X } };
    for (unsigned i = 0; i < SC_PLAN_MAX_V; i++)
        arcs[i] = (sc_topo_arc_t){ A, B, (uint16_t)(X + i), 0, 1 };
    const sc_topo_t t = { arcs, SC_PLAN_MAX_V, NULL, 0, goals, 1, NULL, 0 };
    sc_plan_t p;
    SC_CHECK(sc_plan_compute(&ws, &t, A, 1, NULL, &p) == SC_PLAN_ERROR);
    return 0;
}

/* --- property: every single-node compromise, moving and stopped ------------ */
static int goal_reachable_without(const sc_topo_t *t, uint16_t c, const sc_plan_t *p)
{
    uint8_t reach[64] = { 0 };         /* arcs the attacker can drive */
    int changed = 1;
    while (changed) {
        changed = 0;
        for (unsigned i = 0; i < t->narcs; i++) {
            if (reach[i])
                continue;
            int driven = t->arcs[i].src == c;
            for (unsigned k = 0; !driven && k < t->ninduces; k++) {
                const sc_topo_induce_t *in = &t->induces[k];
                if (in->node != t->arcs[i].src || in->out_dst != t->arcs[i].dst ||
                    in->out_msg != t->arcs[i].msg)
                    continue;
                for (unsigned j = 0; j < t->narcs; j++)
                    if (reach[j] && t->arcs[j].dst == in->node && t->arcs[j].msg == in->in_msg)
                        driven = 1;
            }
            int is_cut = 0;
            for (unsigned k = 0; k < p->ncut; k++)
                is_cut |= p->cut[k] == i;
            if (driven && !is_cut) {
                reach[i] = 1;
                changed = 1;
            }
        }
    }
    for (unsigned i = 0; i < t->narcs; i++)
        for (unsigned g = 0; g < t->ngoals; g++)
            if (reach[i] && t->arcs[i].dst == t->goals[g].node && t->arcs[i].msg == t->goals[g].msg)
                return 1;
    return 0;
}

static int every_single_compromise_yields_a_sound_plan(void)
{
    for (int moving = 0; moving <= 1; moving++) {
        for (uint16_t c = SC_NODE_NONE + 1; c < SC_NODE_COUNT; c++) {
            sc_plan_t p;
            int r = sc_plan_compute(&ws, T, c, moving, NULL, &p);
            SC_CHECK(r == SC_PLAN_NOOP || r == SC_PLAN_CUT || r == SC_PLAN_CONFLICT);
            if (r == SC_PLAN_CONFLICT)
                continue;
            SC_CHECK(!goal_reachable_without(T, c, &p));   /* the cut works */
            for (unsigned k = 0; k < p.ncut; k++) {         /* and spares safety */
                uint16_t f = T->arcs[p.cut[k]].flags;
                SC_CHECK(!(f & (SC_ARC_CONTROL | SC_ARC_SAFETY_ALWAYS)));
                SC_CHECK(!(moving && (f & SC_ARC_SAFETY_MOVING)));
            }
        }
    }
    return 0;
}

int main(void)
{
    SC_RUN(tcu_compromise_cuts_only_immobilize);
    SC_RUN(infotainment_compromise_needs_no_cut);
    SC_RUN(safety_node_compromise_while_moving_is_conflict);
    SC_RUN(aeb_compromise_at_standstill_is_cuttable);
    SC_RUN(sensor_at_standstill_still_conflicts_because_of_ecall);
    SC_RUN(compromised_actuator_is_conflict);
    SC_RUN(extra_goal_from_alert_is_honoured);
    SC_RUN(cut_moves_downstream_through_induction);
    SC_RUN(equal_cost_alternatives_are_deterministic_and_order_independent);
    SC_RUN(rejects_graphs_larger_than_the_vertex_limit);
    SC_RUN(every_single_compromise_yields_a_sound_plan);
    return SC_SUMMARY();
}
