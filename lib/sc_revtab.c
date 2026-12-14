/* sc_revtab.c - SAFE-CUT revocation table (seqlock, single writer). */
#include <sched.h>
#include <string.h>
#include "sc_revtab.h"

/* A reader that keeps seeing a write in progress (e.g. the writer died
 * mid-update) gives up instead of spinning forever inside a server. */
#define SC_REVTAB_MAX_RETRIES 200

static void write_begin(sc_revtab_t *t)
{
    __atomic_store_n(&t->seq, t->seq + 1u, __ATOMIC_RELAXED); /* now odd */
    __atomic_thread_fence(__ATOMIC_RELEASE);
}

static void write_end(sc_revtab_t *t)
{
    t->version++;
    __atomic_store_n(&t->seq, t->seq + 1u, __ATOMIC_RELEASE); /* now even */
}

static int entry_is_valid(const sc_rev_entry_t *e)
{
    if (e->dst_node == 0)
        return 0;                                   /* destination must be concrete */
    if (e->src_node == SC_ANY_NODE && e->src_type == SC_ANY_TYPE)
        return 0;                                   /* would cut every client */
    return e->action == SC_DENY;
}

static int same_key(const sc_rev_entry_t *a, const sc_rev_entry_t *b)
{
    return a->src_node == b->src_node && a->src_type == b->src_type &&
           a->dst_node == b->dst_node && a->msg_type == b->msg_type;
}

void sc_revtab_init(sc_revtab_t *t)
{
    memset(t, 0, sizeof *t);
    t->magic = SC_REVTAB_MAGIC;
}

void sc_revtab_reset(sc_revtab_t *t)
{
    if (t->magic != SC_REVTAB_MAGIC) {              /* fresh or corrupt object */
        uint32_t version = t->version;
        memset(t, 0, sizeof *t);
        t->version = version + 1u;
        __atomic_store_n(&t->magic, SC_REVTAB_MAGIC, __ATOMIC_RELEASE);
        return;
    }
    /* Existing table, possibly left odd by a writer that died mid-update:
     * force odd, clear, then publish a newer even version. Guards that
     * already map this object see the reset without remapping. */
    __atomic_store_n(&t->seq, t->seq | 1u, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    t->count = 0;
    memset(t->e, 0, sizeof t->e);
    write_end(t);
}

int sc_revtab_add(sc_revtab_t *t, const sc_rev_entry_t *entry)
{
    if (t == NULL || entry == NULL || !entry_is_valid(entry))
        return -1;
    for (uint32_t i = 0; i < t->count; i++)
        if (same_key(&t->e[i], entry))
            return 0;                               /* idempotent */
    if (t->count >= SC_REVTAB_MAX)
        return -1;

    write_begin(t);
    t->e[t->count] = *entry;
    t->count++;
    write_end(t);
    return 0;
}

void sc_revtab_clear(sc_revtab_t *t)
{
    write_begin(t);
    t->count = 0;
    memset(t->e, 0, sizeof t->e);
    write_end(t);
}

int sc_revtab_remove_plan(sc_revtab_t *t, uint16_t plan_id)
{
    uint32_t kept = 0;
    int removed = 0;
    if (plan_id == 0)
        return 0;
    for (uint32_t i = 0; i < t->count; i++)
        removed += t->e[i].plan_id == plan_id;
    if (removed == 0)
        return 0;
    write_begin(t);
    for (uint32_t i = 0; i < t->count; i++)
        if (t->e[i].plan_id != plan_id)
            t->e[kept++] = t->e[i];
    memset(&t->e[kept], 0, (t->count - kept) * sizeof t->e[0]);
    t->count = kept;
    write_end(t);
    return removed;
}

static int entry_matches(const sc_rev_entry_t *e, uint16_t src_node, uint32_t src_type,
                         uint16_t dst_node, uint16_t msg_type)
{
    if (e->dst_node != dst_node)
        return 0;
    if (e->src_node != SC_ANY_NODE && e->src_node != src_node)
        return 0;
    if (e->src_type != SC_ANY_TYPE && e->src_type != src_type)
        return 0;
    return e->msg_type == SC_ANY_MSG || e->msg_type == msg_type;
}

static sc_action_t lookup(const sc_revtab_t *t, uint16_t src_node, uint32_t src_type,
                          uint16_t dst_node, uint16_t msg_type, uint32_t *version_out,
                          int explicit_only)
{
    if (t == NULL || __atomic_load_n(&t->magic, __ATOMIC_ACQUIRE) != SC_REVTAB_MAGIC)
        return SC_TABLE_INVALID;

    for (int attempt = 0; attempt < SC_REVTAB_MAX_RETRIES; attempt++) {
        uint32_t s1 = __atomic_load_n(&t->seq, __ATOMIC_ACQUIRE);
        if (s1 & 1u) {
            sched_yield();                          /* let a preempted writer finish */
            continue;
        }

        uint32_t count = __atomic_load_n(&t->count, __ATOMIC_RELAXED);
        if (count > SC_REVTAB_MAX)
            count = SC_REVTAB_MAX;
        sc_action_t result = SC_ALLOW;
        for (uint32_t i = 0; i < count; i++) {
            sc_rev_entry_t e;
            memcpy(&e, (const void *)&t->e[i], sizeof e);
            if (explicit_only && e.msg_type == SC_ANY_MSG)
                continue;
            if (entry_matches(&e, src_node, src_type, dst_node, msg_type)) {
                result = (sc_action_t)e.action;
                break;
            }
        }
        uint32_t version = __atomic_load_n(&t->version, __ATOMIC_RELAXED);

        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (__atomic_load_n(&t->seq, __ATOMIC_RELAXED) == s1) {
            if (version_out != NULL)
                *version_out = version;
            return result;
        }
    }
    return SC_TABLE_INVALID;
}

sc_action_t sc_revtab_match(const sc_revtab_t *t, uint16_t src_node, uint32_t src_type,
                            uint16_t dst_node, uint16_t msg_type, uint32_t *version_out)
{
    return lookup(t, src_node, src_type, dst_node, msg_type, version_out, 0);
}

sc_action_t sc_revtab_match_explicit(const sc_revtab_t *t, uint16_t src_node, uint32_t src_type,
                                     uint16_t dst_node, uint16_t msg_type,
                                     uint32_t *version_out)
{
    return lookup(t, src_node, src_type, dst_node, msg_type, version_out, 1);
}
