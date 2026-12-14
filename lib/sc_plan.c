/* sc_plan.c - min-cut response planner (Edmonds-Karp, source-side cut). */
#include <string.h>
#include "sc_plan.h"

#define V_S 0
#define V_T 1
#define MAX_NODE_ID 256

typedef struct {
    int      nv;
    int16_t  p_of[MAX_NODE_ID];          /* node id -> P vertex */
    int      e_of[SC_PLAN_MAX_V];        /* arc index -> E vertex */
    int      i_of_arc[SC_PLAN_MAX_V];    /* arc index -> I vertex of its port */
    uint16_t port_node[SC_PLAN_MAX_V], port_msg[SC_PLAN_MAX_V];
    int      port_v[SC_PLAN_MAX_V];
    int      nports;
} layout_t;

static int new_vertex(layout_t *l)
{
    return l->nv < SC_PLAN_MAX_V ? l->nv++ : -1;
}

static int port_vertex(layout_t *l, uint16_t node, uint16_t msg, int create)
{
    for (int i = 0; i < l->nports; i++)
        if (l->port_node[i] == node && l->port_msg[i] == msg)
            return l->port_v[i];
    if (!create || l->nports >= SC_PLAN_MAX_V)
        return -1;
    int v = new_vertex(l);
    if (v < 0)
        return -2;
    l->port_node[l->nports] = node;
    l->port_msg[l->nports] = msg;
    l->port_v[l->nports++] = v;
    return v;
}

static int64_t arc_cap(const sc_topo_t *t, unsigned i, int moving)
{
    uint16_t f = t->arcs[i].flags;
    if ((f & (SC_ARC_CONTROL | SC_ARC_SAFETY_ALWAYS)) || (moving && (f & SC_ARC_SAFETY_MOVING)))
        return SC_PLAN_INF;
    return (int64_t)t->arcs[i].weight * ((int64_t)t->narcs + 1) + 1;
}

/* BFS over edges with residual capacity >= min_cap; fills parent, returns
 * whether T was reached. Vertices are visited in index order: deterministic. */
static int bfs(const sc_plan_ws_t *ws, int nv, int64_t min_cap, int *parent, uint8_t *seen)
{
    int queue[SC_PLAN_MAX_V], head = 0, tail = 0;
    memset(seen, 0, (size_t)nv);
    seen[V_S] = 1;
    parent[V_S] = -1;
    queue[tail++] = V_S;
    while (head < tail) {
        int u = queue[head++];
        for (int v = 0; v < nv; v++) {
            int64_t c = min_cap >= SC_PLAN_INF ? ws->orig[u][v] : ws->cap[u][v];
            if (!seen[v] && c >= min_cap && c > 0) {
                seen[v] = 1;
                parent[v] = u;
                queue[tail++] = v;
            }
        }
    }
    return seen[V_T];
}

int sc_plan_compute(sc_plan_ws_t *ws, const sc_topo_t *t, uint16_t compromised,
                    int vehicle_moving, const sc_topo_port_t *extra_goal, sc_plan_t *out)
{
    layout_t l;
    memset(out, 0, sizeof *out);
    memset(&l, 0, sizeof l);
    out->conflict_arc = -1;
    out->result = SC_PLAN_ERROR;
    if (t == NULL || compromised >= MAX_NODE_ID || t->narcs > SC_PLAN_MAX_V)
        return out->result;

    /* An attacker inside a critical actuator cannot be cut off from it. */
    for (unsigned g = 0; g < t->ngoals; g++)
        if (t->goals[g].node == compromised)
            return out->result = SC_PLAN_CONFLICT;
    if (extra_goal != NULL && extra_goal->node == compromised)
        return out->result = SC_PLAN_CONFLICT;

    l.nv = 2;
    for (unsigned i = 0; i < t->narcs; i++) {
        uint16_t s = t->arcs[i].src;
        if (s >= MAX_NODE_ID)
            return out->result;
        if (l.p_of[s] == 0 && (l.p_of[s] = (int16_t)new_vertex(&l)) < 0)
            return out->result;
        if ((l.e_of[i] = new_vertex(&l)) < 0)
            return out->result;
        if ((l.i_of_arc[i] = port_vertex(&l, t->arcs[i].dst, t->arcs[i].msg, 1)) < 0)
            return out->result;
    }
    out->nvertices = (unsigned)l.nv;
    if (l.p_of[compromised] == 0)
        return out->result = SC_PLAN_NOOP;          /* sends nothing */

    /* Only the nv x nv corner of the workspace is used: clear just that. */
    for (int u = 0; u < l.nv; u++)
        memset(ws->orig[u], 0, sizeof(int64_t) * (size_t)l.nv);

    ws->orig[V_S][l.p_of[compromised]] = SC_PLAN_INF;
    for (unsigned i = 0; i < t->narcs; i++) {
        ws->orig[l.p_of[t->arcs[i].src]][l.e_of[i]] = SC_PLAN_INF;
        ws->orig[l.e_of[i]][l.i_of_arc[i]] = arc_cap(t, i, vehicle_moving);
    }
    for (unsigned k = 0; k < t->ninduces; k++) {
        const sc_topo_induce_t *in = &t->induces[k];
        int iv = port_vertex(&l, in->node, in->in_msg, 0);
        int a = sc_topo_find(t, in->node, in->out_dst, in->out_msg);
        if (iv >= 0 && a >= 0)
            ws->orig[iv][l.e_of[a]] = SC_PLAN_INF;
    }
    for (unsigned g = 0; g <= t->ngoals; g++) {
        const sc_topo_port_t *gp = g < t->ngoals ? &t->goals[g] : extra_goal;
        int iv = gp ? port_vertex(&l, gp->node, gp->msg, 0) : -1;
        if (iv >= 0)
            ws->orig[iv][V_T] = SC_PLAN_INF;
    }
    for (int u = 0; u < l.nv; u++)
        memcpy(ws->cap[u], ws->orig[u], sizeof(int64_t) * (size_t)l.nv);

    /* Edmonds-Karp. Stop as soon as the flow proves there is no finite cut. */
    int parent[SC_PLAN_MAX_V];
    uint8_t seen[SC_PLAN_MAX_V];
    int64_t flow = 0;
    while (flow < SC_PLAN_INF && bfs(ws, l.nv, 1, parent, seen)) {
        int64_t b = SC_PLAN_INF;
        for (int v = V_T; v != V_S; v = parent[v])
            if (ws->cap[parent[v]][v] < b)
                b = ws->cap[parent[v]][v];
        for (int v = V_T; v != V_S; v = parent[v]) {
            ws->cap[parent[v]][v] -= b;
            ws->cap[v][parent[v]] += b;
        }
        flow += b;
    }

    if (flow == 0)
        return out->result = SC_PLAN_NOOP;
    if (flow >= SC_PLAN_INF) {
        /* Report the first safety arc on an all-infinite attack path. */
        if (bfs(ws, l.nv, SC_PLAN_INF, parent, seen))
            for (int v = V_T; v != V_S; v = parent[v])
                for (unsigned i = 0; i < t->narcs; i++)
                    if (l.e_of[i] == parent[v] && l.i_of_arc[i] == v &&
                        !(t->arcs[i].flags & SC_ARC_CONTROL))
                        out->conflict_arc = (int)i;
        return out->result = SC_PLAN_CONFLICT;
    }

    /* Source side of the minimum cut = vertices reachable in the residual graph. */
    bfs(ws, l.nv, 1, parent, seen);
    for (unsigned i = 0; i < t->narcs; i++) {
        if (seen[l.e_of[i]] && !seen[l.i_of_arc[i]] && ws->orig[l.e_of[i]][l.i_of_arc[i]] > 0) {
            if (out->ncut >= SC_PLAN_MAX_CUT)
                return out->result = SC_PLAN_ERROR;
            out->cut[out->ncut++] = (uint16_t)i;
            out->cost += ws->orig[l.e_of[i]][l.i_of_arc[i]];
        }
    }
    return out->result = SC_PLAN_CUT;
}
