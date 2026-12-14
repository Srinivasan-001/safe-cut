/* test_reach.c - independent reachability oracle, and property tests of the
 * min-cut planner against it on random topologies (soundness, safety,
 * conflict correctness and optimality by brute force). */
#include <string.h>
#include "sc_test.h"
#include "sc_plan.h"
#include "sc_reach.h"

static sc_plan_ws_t ws;
static const sc_topo_t *T = &sc_topology;

static void cut_mask(const sc_plan_t *p, uint8_t *removed, unsigned n)
{
    memset(removed, 0, n);
    for (unsigned i = 0; i < p->ncut; i++)
        removed[p->cut[i]] = 1;
}

static int real_topology_tcu_reaches_brake_until_cut(void)
{
    uint8_t rm[SC_PLAN_MAX_V];
    sc_plan_t p;
    SC_CHECK(sc_reach_goal(T, SC_NODE_TCU, NULL, NULL) == 1);
    SC_CHECK(sc_plan_compute(&ws, T, SC_NODE_TCU, 1, NULL, &p) == SC_PLAN_CUT);
    cut_mask(&p, rm, sizeof rm);
    SC_CHECK(sc_reach_goal(T, SC_NODE_TCU, rm, NULL) == 0);
    return 0;
}

static int infotainment_reaches_nothing(void)
{
    SC_CHECK(sc_reach_goal(T, SC_NODE_INFOTAIN, NULL, NULL) == 0);
    return 0;
}

static int partial_cut_of_aeb_still_reaches_steering(void)
{
    uint8_t rm[SC_PLAN_MAX_V] = { 0 };
    int a = sc_topo_find(T, SC_NODE_AEB, SC_NODE_BRAKE, SC_MSG_BRAKE_REQ);
    SC_CHECK(a >= 0);
    rm[a] = 1;
    SC_CHECK(sc_reach_goal(T, SC_NODE_AEB, rm, NULL) == 1);
    return 0;
}

static int induced_flow_is_followed(void)
{
    /* The sensor reaches the brake only through AEB's induced BRAKE_REQ. */
    uint8_t rm[SC_PLAN_MAX_V] = { 0 };
    int b = sc_topo_find(T, SC_NODE_AEB, SC_NODE_BRAKE, SC_MSG_BRAKE_REQ);
    int s = sc_topo_find(T, SC_NODE_AEB, SC_NODE_STEER, SC_MSG_STEER_REQ);
    int e = sc_topo_find(T, SC_NODE_SENSOR, SC_NODE_ECALL, SC_MSG_CRASH);
    SC_CHECK(b >= 0 && s >= 0 && e >= 0);
    rm[b] = rm[s] = rm[e] = 1;
    SC_CHECK(sc_reach_goal(T, SC_NODE_SENSOR, rm, NULL) == 0);
    rm[b] = 0;
    SC_CHECK(sc_reach_goal(T, SC_NODE_SENSOR, rm, NULL) == 1);
    return 0;
}

/* ---------- random topologies ---------- */

#define RN_NODES 6
#define RN_ARCS  12

static uint32_t rng = 12345u;
static uint32_t rnd(uint32_t n)
{
    rng = rng * 1103515245u + 12345u;
    return (rng >> 16) % n;
}

typedef struct {
    sc_topo_arc_t    arcs[RN_ARCS];
    sc_topo_induce_t ind[4];
    sc_topo_port_t   goals[2];
    sc_topo_t        t;
} rtopo_t;

static void random_topo(rtopo_t *r)
{
    memset(r, 0, sizeof *r);
    r->t.arcs = r->arcs;
    r->t.induces = r->ind;
    r->t.goals = r->goals;
    unsigned want = 4 + rnd(RN_ARCS - 3), n = 0;
    while (n < want) {
        sc_topo_arc_t a = { (uint16_t)(1 + rnd(RN_NODES)), (uint16_t)(1 + rnd(RN_NODES)),
                            (uint16_t)(1 + rnd(3)), 0, 1 + rnd(9) };
        if (a.src == a.dst || sc_topo_find(&r->t, a.src, a.dst, a.msg) >= 0)
            continue;
        uint32_t f = rnd(10);
        a.flags = f == 0 ? SC_ARC_SAFETY_ALWAYS : f == 1 ? SC_ARC_SAFETY_MOVING
                : f == 2 ? SC_ARC_CONTROL : 0;
        r->arcs[n++] = a;
        r->t.narcs = n;
    }
    /* Induced flows: a node that receives an arc forwards on one of its own arcs. */
    for (unsigned k = 0; k < 4 && r->t.ninduces < 4; k++) {
        const sc_topo_arc_t *in = &r->arcs[rnd(n)], *out = &r->arcs[rnd(n)];
        if (out->src == in->dst && rnd(2))
            r->ind[r->t.ninduces++] = (sc_topo_induce_t){ in->dst, in->msg, out->dst, out->msg };
    }
    r->t.ngoals = 1 + rnd(2);
    for (unsigned g = 0; g < r->t.ngoals; g++) {
        const sc_topo_arc_t *a = &r->arcs[rnd(n)];
        r->goals[g] = (sc_topo_port_t){ a->dst, a->msg };
    }
}

static int infinite(const sc_topo_arc_t *a, int moving)
{
    return (a->flags & (SC_ARC_CONTROL | SC_ARC_SAFETY_ALWAYS)) ||
           (moving && (a->flags & SC_ARC_SAFETY_MOVING));
}

/* Cheapest set of finite arcs that disconnects, by exhaustive search (-1: none). */
static int64_t brute_min_cut(const sc_topo_t *t, uint16_t c, int moving)
{
    int64_t best = -1;
    uint8_t rm[RN_ARCS];
    for (uint32_t m = 0; m < (1u << t->narcs); m++) {
        int64_t cost = 0;
        int ok = 1;
        for (unsigned i = 0; i < t->narcs && ok; i++) {
            rm[i] = (m >> i) & 1;
            if (rm[i]) {
                if (infinite(&t->arcs[i], moving))
                    ok = 0;
                cost += (int64_t)t->arcs[i].weight * ((int64_t)t->narcs + 1) + 1;
            }
        }
        if (ok && (best < 0 || cost < best) && !sc_reach_goal(t, c, rm, NULL))
            best = cost;
    }
    return best;
}

static int planner_agrees_with_oracle_on_random_topologies(void)
{
    static rtopo_t r;
    unsigned cuts = 0, conflicts = 0, noops = 0;
    for (int iter = 0; iter < 3000; iter++) {
        random_topo(&r);
        uint16_t c = (uint16_t)(1 + rnd(RN_NODES));
        int moving = (int)rnd(2);
        sc_plan_t p;
        int res = sc_plan_compute(&ws, &r.t, c, moving, NULL, &p);
        int reach = sc_reach_goal(&r.t, c, NULL, NULL);
        int64_t best = brute_min_cut(&r.t, c, moving);
        uint8_t rm[RN_ARCS];
        int goal_node = 0;
        for (unsigned g = 0; g < r.t.ngoals; g++)
            goal_node |= r.goals[g].node == c;

        if (res == SC_PLAN_NOOP) {
            noops++;
            SC_CHECK(reach == 0);                                 /* nothing to contain */
        } else if (res == SC_PLAN_CUT) {
            cuts++;
            cut_mask(&p, rm, sizeof rm);
            SC_CHECK(sc_reach_goal(&r.t, c, rm, NULL) == 0);      /* sound */
            for (unsigned i = 0; i < p.ncut; i++)
                SC_CHECK(!infinite(&r.t.arcs[p.cut[i]], moving)); /* safety kept */
            SC_CHECK(p.cost == best);                             /* optimal */
        } else {
            SC_CHECK(res == SC_PLAN_CONFLICT);
            conflicts++;
            SC_CHECK(goal_node || best < 0);                      /* no safe cut exists */
        }
    }
    printf("    random topologies: %u cut, %u conflict, %u no-op\n", cuts, conflicts, noops);
    SC_CHECK(cuts > 100 && conflicts > 50 && noops > 50);
    return 0;
}

int main(void)
{
    SC_RUN(real_topology_tcu_reaches_brake_until_cut);
    SC_RUN(infotainment_reaches_nothing);
    SC_RUN(partial_cut_of_aeb_still_reaches_steering);
    SC_RUN(induced_flow_is_followed);
    SC_RUN(planner_agrees_with_oracle_on_random_topologies);
    return SC_SUMMARY();
}
