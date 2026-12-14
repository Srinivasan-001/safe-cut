/* sc_topo.c - lookups over the generated topology tables. */
#include "sc_topo.h"

int sc_topo_find(const sc_topo_t *t, uint16_t src, uint16_t dst, uint16_t msg)
{
    for (unsigned i = 0; i < t->narcs; i++)
        if (t->arcs[i].src == src && t->arcs[i].dst == dst && t->arcs[i].msg == msg)
            return (int)i;
    return -1;
}
