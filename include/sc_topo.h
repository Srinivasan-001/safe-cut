/*
 * sc_topo.h - declared SAFE-CUT topology, generated at build time from
 * config/topology.json by host/gen_topology.py (lib/sc_topo_gen.c).
 *
 * Used by the guard as an allowlist (a sender may only send its declared
 * message types to a server) and by the planner as its graph.
 */
#ifndef SC_TOPO_H
#define SC_TOPO_H

#include <stdint.h>
#include "sc_proto.h"

#define SC_ARC_SAFETY_ALWAYS 0x1u /* on a safety chain at all times (eCall)       */
#define SC_ARC_SAFETY_MOVING 0x2u /* on a safety chain while the vehicle moves    */
#define SC_ARC_CONTROL       0x4u /* SAFE-CUT control plane: never cut            */
#define SC_ARC_PERIODIC      0x8u /* sent periodically: must keep flowing         */

typedef struct {
    uint16_t src, dst, msg, flags;
    uint32_t weight;              /* functional-loss weight if this arc is cut */
} sc_topo_arc_t;

/* A message 'in_msg' received by 'node' makes it send 'out_msg' to 'out_dst'. */
typedef struct { uint16_t node, in_msg, out_dst, out_msg; } sc_topo_induce_t;
typedef struct { uint16_t node, msg; } sc_topo_port_t;
typedef struct { const char *name; const uint16_t *arcs; unsigned narcs; } sc_topo_chain_t;

typedef struct {
    const sc_topo_arc_t    *arcs;    unsigned narcs;
    const sc_topo_induce_t *induces; unsigned ninduces;
    const sc_topo_port_t   *goals;   unsigned ngoals;   /* critical ports */
    const sc_topo_chain_t  *chains;  unsigned nchains;
} sc_topo_t;

extern const sc_topo_t sc_topology;

/* Index of the declared arc (src -> dst, msg) or -1. */
int sc_topo_find(const sc_topo_t *t, uint16_t src, uint16_t dst, uint16_t msg);

#endif /* SC_TOPO_H */
