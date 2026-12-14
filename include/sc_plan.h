/*
 * sc_plan.h - SAFE-CUT response planner.
 *
 * Builds the attacker-reach graph from the declared topology and computes a
 * minimum cut separating the compromised node from every critical port.
 *
 *   S --inf--> P(c)                      attacker controls node c
 *   P(n) --inf--> E(a)                   node n can drive each arc a it sends on
 *   E(a) --cap(a)--> I(dst,msg)          the only cuttable arcs = guard revocations
 *   I(n,in) --inf--> E(a')               induced flow: n forwards 'in' as a'
 *   I(goal) --inf--> T                   critical ports (actuators, eCall)
 *
 * cap(a) is infinite for control-plane arcs, always-on safety arcs, and
 * moving-only safety arcs while the vehicle moves; otherwise it is
 * weight * (narcs + 1) + 1, so among equal-weight cuts the smallest wins.
 * A max flow >= SC_PLAN_INF means no finite cut exists: the attacker reaches
 * a critical port only through safety arcs - a SAFETY-SECURITY CONFLICT.
 * The cut returned is the source-side minimum cut (closest to the attacker),
 * which is unique, so the result does not depend on arc order.
 */
#ifndef SC_PLAN_H
#define SC_PLAN_H

#include <stdint.h>
#include "sc_topo.h"

#ifndef SC_PLAN_MAX_V            /* sc_eval builds with a larger workspace */
#define SC_PLAN_MAX_V   64
#endif
#ifndef SC_PLAN_MAX_CUT
#define SC_PLAN_MAX_CUT 16
#endif
#define SC_PLAN_INF     ((int64_t)1 << 40)

typedef enum {
    SC_PLAN_ERROR    = -1,  /* graph too large / bad input */
    SC_PLAN_NOOP     = 0,   /* no critical port reachable: nothing to cut */
    SC_PLAN_CUT      = 1,   /* finite cut found */
    SC_PLAN_CONFLICT = 2    /* only safety arcs separate attacker and goal */
} sc_plan_result_t;

typedef struct {
    int      result;                  /* sc_plan_result_t */
    int64_t  cost;                    /* sum of cut capacities */
    unsigned ncut;
    uint16_t cut[SC_PLAN_MAX_CUT];    /* topology arc indices, ascending */
    int      conflict_arc;            /* CONFLICT: a safety arc on the attack path, or -1
                                         if the compromised node is itself a goal */
    unsigned nvertices;
} sc_plan_t;

/* Caller-provided workspace (about 33 KB) so the planner never allocates. */
typedef struct {
    int64_t cap[SC_PLAN_MAX_V][SC_PLAN_MAX_V];
    int64_t orig[SC_PLAN_MAX_V][SC_PLAN_MAX_V];
} sc_plan_ws_t;

int sc_plan_compute(sc_plan_ws_t *ws, const sc_topo_t *t, uint16_t compromised,
                    int vehicle_moving, const sc_topo_port_t *extra_goal, sc_plan_t *out);

#endif /* SC_PLAN_H */
