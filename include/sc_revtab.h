/*
 * sc_revtab.h - SAFE-CUT revocation table.
 *
 * The response manager is the only writer. Guards in every server map the
 * table read-only and consult it for each incoming message. Writers and
 * readers synchronise with a seqlock so readers never block.
 *
 * Matching rules
 *   - dst_node must be a concrete node id (never a wildcard).
 *   - src_node == SC_ANY_NODE : matches any sender node (sender identity is
 *     the node the kernel-reported pid is registered as; unregistered
 *     senders are refused before the table is consulted).
 *   - src_type == SC_ANY_TYPE : matches any sender secpol type id.
 *   - An entry may not wildcard BOTH src_node and src_type; such an entry
 *     would cut every client of a server, including safety clients.
 *   - msg_type == SC_ANY_MSG  : matches every message type on that edge.
 */
#ifndef SC_REVTAB_H
#define SC_REVTAB_H

#include <stdint.h>

#define SC_REVTAB_MAGIC   0x53435254u /* "SCRT" */
#define SC_REVTAB_MAX     64u
#define SC_ANY_NODE       0
#define SC_ANY_TYPE       0u
#define SC_ANY_MSG        0u

typedef enum {
    SC_ALLOW         = 0,
    SC_DENY          = 1,
    SC_TABLE_INVALID = 2 /* table not initialised/corrupt: guard applies its own policy */
} sc_action_t;

typedef struct {
    uint16_t src_node;  /* SC_ANY_NODE or an sc_node_t */
    uint16_t plan_id;   /* response plan that added it; 0 = manual */
    uint32_t src_type;  /* SC_ANY_TYPE or a secpol type id */
    uint16_t dst_node;  /* sc_node_t of the server enforcing the entry */
    uint16_t msg_type;  /* SC_ANY_MSG or an SC_MSG_* value */
    uint32_t action;    /* sc_action_t (SC_DENY in M1) */
} sc_rev_entry_t;

typedef struct {
    uint32_t       magic;
    uint32_t       seq;      /* seqlock counter: odd while a write is in progress */
    uint32_t       version;  /* bumped once per successful mutation; guards ACK it */
    uint32_t       count;
    sc_rev_entry_t e[SC_REVTAB_MAX];
} sc_revtab_t;

/* Writer side (response manager only). Return 0 on success, -1 on error. */
void sc_revtab_init(sc_revtab_t *t);
int  sc_revtab_add(sc_revtab_t *t, const sc_rev_entry_t *entry);
void sc_revtab_clear(sc_revtab_t *t);
/* Remove every entry added by plan_id (rollback). Returns the number removed. */
int  sc_revtab_remove_plan(sc_revtab_t *t, uint16_t plan_id);
/* Re-initialise in place (response manager start/restart). Works on a fresh
 * zeroed object, a corrupt one, or one left mid-write by a dead writer; the
 * version only ever increases so guards' ACKs stay monotonic. */
void sc_revtab_reset(sc_revtab_t *t);

/* Reader side (guards). Lock-free; safe against a concurrent writer.
 * If version_out is non-NULL it receives the table version that was used. */
sc_action_t sc_revtab_match(const sc_revtab_t *t, uint16_t src_node, uint32_t src_type,
                            uint16_t dst_node, uint16_t msg_type, uint32_t *version_out);

/* As sc_revtab_match, but ignores entries whose msg_type is SC_ANY_MSG.
 * Guards use this for declared safety message types: a safety type is only
 * revoked by an entry that names it explicitly, never by an edge wildcard. */
sc_action_t sc_revtab_match_explicit(const sc_revtab_t *t, uint16_t src_node, uint32_t src_type,
                                     uint16_t dst_node, uint16_t msg_type,
                                     uint32_t *version_out);

#endif /* SC_REVTAB_H */
