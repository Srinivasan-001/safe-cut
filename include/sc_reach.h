/*
 * sc_reach.h - independent reachability oracle for the attacker-reach model.
 *
 * Deliberately shares no code with the max-flow planner: a plain fixpoint
 * over "arcs the attacker can drive". An attacker in node c drives every arc
 * c sends on; delivering (dst, msg) makes dst send each arc it is declared to
 * induce from that message. The attacker reaches a goal if it can deliver a
 * critical port (dst, msg), or if it is itself a node owning a critical port.
 * Used to verify plans, to score baseline strategies and in property tests.
 */
#ifndef SC_REACH_H
#define SC_REACH_H

#include <stdint.h>
#include "sc_topo.h"

/* removed: one byte per topology arc (non-zero = revoked), or NULL.
 * Returns 1 if a goal is reachable, 0 if not, -1 on bad input. */
int sc_reach_goal(const sc_topo_t *t, uint16_t compromised, const uint8_t *removed,
                  const sc_topo_port_t *extra_goal);

#endif /* SC_REACH_H */
