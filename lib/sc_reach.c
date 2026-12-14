/* sc_reach.c - reachability oracle (see sc_reach.h). */
#include <stdlib.h>
#include <string.h>
#include "sc_reach.h"

#define REACH_MAX_ARCS 4096

static int is_goal(const sc_topo_t *t, const sc_topo_port_t *extra, uint16_t node, uint16_t msg)
{
    for (unsigned g = 0; g < t->ngoals; g++)
        if (t->goals[g].node == node && t->goals[g].msg == msg)
            return 1;
    return extra != NULL && extra->node == node && extra->msg == msg;
}

int sc_reach_goal(const sc_topo_t *t, uint16_t c, const uint8_t *removed,
                  const sc_topo_port_t *extra)
{
    if (t == NULL || t->narcs > REACH_MAX_ARCS)
        return -1;
    for (unsigned g = 0; g < t->ngoals; g++)
        if (t->goals[g].node == c)
            return 1;                        /* attacker owns an actuator */
    if (extra != NULL && extra->node == c)
        return 1;

    uint8_t *driven = calloc(t->narcs ? t->narcs : 1, 1);
    if (driven == NULL)
        return -1;
    for (unsigned i = 0; i < t->narcs; i++)
        driven[i] = t->arcs[i].src == c;

    int reached = 0, changed = 1;
    while (changed && !reached) {
        changed = 0;
        for (unsigned i = 0; i < t->narcs && !reached; i++) {
            if (!driven[i] || (removed != NULL && removed[i]))
                continue;
            const sc_topo_arc_t *a = &t->arcs[i];
            if (is_goal(t, extra, a->dst, a->msg)) {
                reached = 1;
                break;
            }
            for (unsigned k = 0; k < t->ninduces; k++) {
                const sc_topo_induce_t *in = &t->induces[k];
                if (in->node != a->dst || in->in_msg != a->msg)
                    continue;
                int o = sc_topo_find(t, in->node, in->out_dst, in->out_msg);
                if (o >= 0 && !driven[o]) {
                    driven[o] = 1;
                    changed = 1;
                }
            }
        }
    }
    free(driven);
    return reached;
}
