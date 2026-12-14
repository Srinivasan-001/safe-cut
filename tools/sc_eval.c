/*
 * sc_eval - M3 evaluation of the SAFE-CUT planner (no IPC; pure computation).
 *
 *   sc_eval baselines      SAFE-CUT vs common responses on the declared topology
 *   sc_eval scale [reps]   planner run time on synthetic topologies of growing size
 *
 * Containment of every strategy is judged by the independent reachability
 * oracle (sc_reach), not by the planner itself.
 * Built with a larger planner workspace (-DSC_PLAN_MAX_V=1024) for scaling.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "sc_plan.h"
#include "sc_reach.h"

static sc_plan_ws_t ws;

static int is_safety(const sc_topo_arc_t *a, int moving)
{
    return (a->flags & SC_ARC_SAFETY_ALWAYS) || (moving && (a->flags & SC_ARC_SAFETY_MOVING));
}

/* ------------------------------------------------------------ baselines */

typedef struct {
    int contained;      /* oracle: no critical port reachable */
    int safety_lost;    /* safety arcs removed while they are needed */
    int ecall_lost;     /* always-on (eCall) arcs removed */
    int arcs_lost;      /* other declared arcs removed */
    int mrm;            /* vehicle brought to a controlled stop first */
} outcome_t;

static void score(const sc_topo_t *t, uint16_t c, int moving, const uint8_t *rm, outcome_t *o)
{
    o->contained = sc_reach_goal(t, c, rm, NULL) == 0;
    o->safety_lost = o->ecall_lost = o->arcs_lost = 0;
    for (unsigned i = 0; i < t->narcs; i++) {
        const sc_topo_arc_t *a = &t->arcs[i];
        if (!rm[i] || (a->flags & SC_ARC_CONTROL))
            continue;
        if (a->flags & SC_ARC_SAFETY_ALWAYS)
            o->ecall_lost++;
        if (is_safety(a, moving))
            o->safety_lost++;
        else
            o->arcs_lost++;
    }
}

static int baselines(void)
{
    const sc_topo_t *t = &sc_topology;
    uint8_t rm[SC_PLAN_MAX_V];
    static const uint16_t nodes[] = { SC_NODE_TCU, SC_NODE_INFOTAIN, SC_NODE_AEB, SC_NODE_SENSOR,
                                      SC_NODE_ECALL, SC_NODE_MODEM, SC_NODE_BRAKE, SC_NODE_STEER };
    int totals[4][6] = { { 0 } };   /* contained, safety-violating, ecall-lost, arcs, safe-contained, mrm */
    const char *names[4] = { "no response", "kill process", "block all egress", "SAFE-CUT" };

    printf("| compromised | vehicle | strategy | contained | safety arcs cut while needed | eCall arcs cut | other arcs cut | MRM |\n");
    printf("|---|---|---|---|---|---|---|---|\n");
    int cases = 0;
    for (unsigned n = 0; n < sizeof nodes / sizeof nodes[0]; n++) {
        for (int moving = 1; moving >= 0; moving--) {
            uint16_t c = nodes[n];
            outcome_t o[4];
            memset(o, 0, sizeof o);
            cases++;
            /* 0: no response */
            memset(rm, 0, sizeof rm);
            score(t, c, moving, rm, &o[0]);
            /* 1: kill the process: every arc to or from it disappears, and a
             * killed actuator server can no longer be driven by anyone */
            for (unsigned i = 0; i < t->narcs; i++)
                rm[i] = t->arcs[i].src == c || t->arcs[i].dst == c;
            score(t, c, moving, rm, &o[1]);
            for (unsigned g = 0; g < t->ngoals; g++)
                if (t->goals[g].node == c)
                    o[1].contained = 1;
            /* 2: block all egress of the node */
            for (unsigned i = 0; i < t->narcs; i++)
                rm[i] = t->arcs[i].src == c;
            score(t, c, moving, rm, &o[2]);
            /* 3: SAFE-CUT (CONFLICT while moving -> MRM, then re-plan at standstill) */
            sc_plan_t p;
            int r = sc_plan_compute(&ws, t, c, moving, NULL, &p);
            int mode = moving, mrm = 0;
            if (r == SC_PLAN_CONFLICT && moving) {
                mrm = 1;
                mode = 0;
                r = sc_plan_compute(&ws, t, c, 0, NULL, &p);
            }
            memset(rm, 0, sizeof rm);
            if (r == SC_PLAN_CUT)
                for (unsigned i = 0; i < p.ncut; i++)
                    rm[p.cut[i]] = 1;
            score(t, c, mode, rm, &o[3]);       /* safety judged when the cut is made */
            o[3].mrm = mrm || (r == SC_PLAN_CONFLICT && !o[3].contained);

            for (int s = 0; s < 4; s++) {
                printf("| %s | %s | %s | %s | %d | %d | %d | %s |\n", sc_node_name((sc_node_t)c),
                       moving ? "moving" : "stopped", names[s], o[s].contained ? "yes" : "**no**",
                       o[s].safety_lost, o[s].ecall_lost, o[s].arcs_lost, o[s].mrm ? "yes" : "-");
                totals[s][0] += o[s].contained;
                totals[s][1] += o[s].safety_lost > 0;
                totals[s][2] += o[s].ecall_lost > 0;
                totals[s][3] += o[s].arcs_lost;
                totals[s][4] += o[s].contained && o[s].safety_lost == 0;
                totals[s][5] += o[s].mrm;
            }
        }
    }
    printf("\n| strategy | attacker cut off | ...without cutting a needed safety arc | cut a needed safety arc | lost eCall | controlled stop (MRM) | other arcs cut (total) |\n");
    printf("|---|---|---|---|---|---|---|\n");
    for (int s = 0; s < 4; s++)
        printf("| %s | %d/%d | %d/%d | %d/%d | %d/%d | %d/%d | %d |\n", names[s], totals[s][0], cases,
               totals[s][4], cases, totals[s][1], cases, totals[s][2], cases, totals[s][5], cases,
               totals[s][3]);
    return 0;
}

/* ------------------------------------------------------------ scaling */

enum { M_FRAME = 1, M_ACT, M_CONFIG, M_STATUS, M_REMOTE, M_DIAG };
#define MAX_ZONES 80
#define MAX_ARCS  (5 * MAX_ZONES + 2)

typedef struct {
    sc_topo_arc_t    arcs[MAX_ARCS];
    sc_topo_induce_t ind[3 * MAX_ZONES];
    sc_topo_port_t   goals[2 * MAX_ZONES];
    sc_topo_t        t;
} synth_t;

/* Z zones: sensor -> controller -> actuator (safety while moving), a gateway
 * that configures and diagnoses every zone, and a telematics unit that sends
 * remote commands to the gateway. Node 1 = telematics, 2 = gateway. */
static void synth(synth_t *s, unsigned z)
{
    memset(s, 0, sizeof *s);
    unsigned na = 0, ni = 0, ng = 0;
#define ARC(S, D, M, F, W) (s->arcs[na++] = (sc_topo_arc_t){ (S), (D), (M), (F), (W) })
    ARC(1, 2, M_REMOTE, 0, 4);
    ARC(2, 1, M_STATUS, 0, 1);
    for (unsigned k = 0; k < z; k++) {
        uint16_t sn = (uint16_t)(3 + 3 * k), cn = sn + 1, an = sn + 2;
        ARC(sn, cn, M_FRAME, SC_ARC_SAFETY_MOVING | SC_ARC_PERIODIC, 5);
        ARC(cn, an, M_ACT, SC_ARC_SAFETY_MOVING, 5);
        ARC(2, cn, M_DIAG, 0, 2);
        ARC(2, an, M_CONFIG, 0, 3);
        ARC(an, 2, M_STATUS, 0, 1);
        s->ind[ni++] = (sc_topo_induce_t){ cn, M_FRAME, an, M_ACT };
        s->ind[ni++] = (sc_topo_induce_t){ cn, M_DIAG, an, M_ACT };
        s->ind[ni++] = (sc_topo_induce_t){ 2, M_REMOTE, an, M_CONFIG };
        s->goals[ng++] = (sc_topo_port_t){ an, M_ACT };
        s->goals[ng++] = (sc_topo_port_t){ an, M_CONFIG };
    }
#undef ARC
    s->t = (sc_topo_t){ s->arcs, na, s->ind, ni, s->goals, ng, NULL, 0 };
}

static uint64_t now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static int cmp_u64(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return x < y ? -1 : x > y;
}

static int scale(int reps)
{
    static synth_t s;
    static uint8_t rm[MAX_ARCS];
    static const unsigned zones[] = { 1, 2, 5, 10, 20, 40, 80 };
    static const struct { const char *name; uint16_t node; } who[] = {
        { "telematics", 1 }, { "gateway", 2 }, { "zone-0 controller", 4 } };
    uint64_t *t_ns = malloc(sizeof(uint64_t) * (size_t)reps);
    if (t_ns == NULL)
        return 1;
    printf("zones,arcs,vertices,compromised,result,cut_arcs,verified,median_us,p99_us,max_us\n");
    for (unsigned zi = 0; zi < sizeof zones / sizeof zones[0]; zi++) {
        synth(&s, zones[zi]);
        for (unsigned w = 0; w < 3; w++) {
            sc_plan_t p;
            int r = 0;
            for (int i = 0; i < reps; i++) {
                uint64_t t0 = now_ns();
                r = sc_plan_compute(&ws, &s.t, who[w].node, 1, NULL, &p);
                t_ns[i] = now_ns() - t0;
            }
            qsort(t_ns, (size_t)reps, sizeof t_ns[0], cmp_u64);
            const char *verified = "n/a";
            if (r == SC_PLAN_CUT) {
                memset(rm, 0, sizeof rm);
                int safe = 1;
                for (unsigned i = 0; i < p.ncut; i++) {
                    rm[p.cut[i]] = 1;
                    safe &= !is_safety(&s.t.arcs[p.cut[i]], 1);
                }
                verified = (sc_reach_goal(&s.t, who[w].node, rm, NULL) == 0 && safe) ? "yes" : "NO";
            } else if (r == SC_PLAN_CONFLICT) {
                /* confirm: even removing every non-safety arc leaves a path */
                for (unsigned i = 0; i < s.t.narcs; i++)
                    rm[i] = !is_safety(&s.t.arcs[i], 1);
                verified = sc_reach_goal(&s.t, who[w].node, rm, NULL) == 1 ? "yes" : "NO";
            }
            printf("%u,%u,%u,%s,%s,%u,%s,%.1f,%.1f,%.1f\n", zones[zi], s.t.narcs, p.nvertices,
                   who[w].name,
                   r == SC_PLAN_CUT ? "CUT" : r == SC_PLAN_CONFLICT ? "CONFLICT"
                   : r == SC_PLAN_NOOP ? "NOOP" : "ERROR",
                   p.ncut, verified, t_ns[reps / 2] / 1e3, t_ns[(reps * 99) / 100] / 1e3,
                   t_ns[reps - 1] / 1e3);
        }
    }
    /* The deployed topology, for reference. */
    sc_plan_t p;
    for (int i = 0; i < reps; i++) {
        uint64_t t0 = now_ns();
        sc_plan_compute(&ws, &sc_topology, SC_NODE_TCU, 1, NULL, &p);
        t_ns[i] = now_ns() - t0;
    }
    qsort(t_ns, (size_t)reps, sizeof t_ns[0], cmp_u64);
    printf("deployed,%u,%u,sc_tcu_app,CUT,%u,yes,%.1f,%.1f,%.1f\n", sc_topology.narcs, p.nvertices,
           p.ncut, t_ns[reps / 2] / 1e3, t_ns[(reps * 99) / 100] / 1e3, t_ns[reps - 1] / 1e3);
    free(t_ns);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "baselines") == 0)
        return baselines();
    if (argc >= 2 && strcmp(argv[1], "scale") == 0)
        return scale(argc >= 3 && atoi(argv[2]) > 0 ? atoi(argv[2]) : 200);
    fprintf(stderr, "usage: sc_eval baselines | scale [reps]\n");
    return 2;
}
