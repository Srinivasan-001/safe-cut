/* test_revtab.c - unit tests for the SAFE-CUT revocation table. */
#include <string.h>
#include "sc_revtab.h"
#include "sc_test.h"

enum { BRAKE = 3, MODEM = 5, MSG_IMMOBILIZE = 0x1003, MSG_STATUS = 0x1004 };
enum { TCU_PID = 7, AEB_PID = 2, TCU_TYPE = 77 };  /* sender node ids */

static sc_revtab_t t;

static sc_rev_entry_t entry(uint16_t node, uint32_t type, uint16_t dst, uint16_t msg)
{
    sc_rev_entry_t e = { .src_node = node, .plan_id = 0, .src_type = type, .dst_node = dst,
                         .msg_type = msg, .action = SC_DENY };
    return e;
}

static int remove_plan_drops_only_that_plans_entries(void)
{
    uint32_t v1, v2;
    sc_revtab_init(&t);
    sc_rev_entry_t manual = entry(TCU_PID, SC_ANY_TYPE, MODEM, MSG_STATUS);
    sc_rev_entry_t p3a = entry(TCU_PID, SC_ANY_TYPE, BRAKE, MSG_IMMOBILIZE);
    sc_rev_entry_t p3b = entry(AEB_PID, SC_ANY_TYPE, BRAKE, MSG_STATUS);
    p3a.plan_id = p3b.plan_id = 3;
    SC_CHECK(sc_revtab_add(&t, &manual) == 0);
    SC_CHECK(sc_revtab_add(&t, &p3a) == 0);
    SC_CHECK(sc_revtab_add(&t, &p3b) == 0);
    (void)sc_revtab_match(&t, TCU_PID, 0, BRAKE, MSG_IMMOBILIZE, &v1);
    SC_CHECK(sc_revtab_remove_plan(&t, 3) == 2);
    SC_CHECK(sc_revtab_match(&t, TCU_PID, 0, BRAKE, MSG_IMMOBILIZE, &v2) == SC_ALLOW);
    SC_CHECK(sc_revtab_match(&t, AEB_PID, 0, BRAKE, MSG_STATUS, NULL) == SC_ALLOW);
    SC_CHECK(sc_revtab_match(&t, TCU_PID, 0, MODEM, MSG_STATUS, NULL) == SC_DENY);
    SC_CHECK(v2 > v1);
    SC_CHECK(sc_revtab_remove_plan(&t, 9) == 0);
    return 0;
}

static int entry_is_sixteen_bytes(void)
{
    SC_CHECK(sizeof(sc_rev_entry_t) == 16);
    return 0;
}

static int empty_table_allows_everything(void)
{
    sc_revtab_init(&t);
    SC_CHECK(sc_revtab_match(&t, TCU_PID, 0, BRAKE, MSG_IMMOBILIZE, NULL) == SC_ALLOW);
    return 0;
}

static int exact_entry_denies_only_that_edge_and_type(void)
{
    sc_revtab_init(&t);
    sc_rev_entry_t e = entry(TCU_PID, SC_ANY_TYPE, BRAKE, MSG_IMMOBILIZE);
    SC_CHECK(sc_revtab_add(&t, &e) == 0);
    SC_CHECK(sc_revtab_match(&t, TCU_PID, 0, BRAKE, MSG_IMMOBILIZE, NULL) == SC_DENY);
    SC_CHECK(sc_revtab_match(&t, TCU_PID, 0, BRAKE, MSG_STATUS, NULL) == SC_ALLOW);  /* other type */
    SC_CHECK(sc_revtab_match(&t, TCU_PID, 0, MODEM, MSG_IMMOBILIZE, NULL) == SC_ALLOW); /* other server */
    SC_CHECK(sc_revtab_match(&t, AEB_PID, 0, BRAKE, MSG_IMMOBILIZE, NULL) == SC_ALLOW); /* safety client */
    return 0;
}

static int msg_wildcard_denies_whole_edge(void)
{
    sc_revtab_init(&t);
    sc_rev_entry_t e = entry(TCU_PID, SC_ANY_TYPE, BRAKE, SC_ANY_MSG);
    SC_CHECK(sc_revtab_add(&t, &e) == 0);
    SC_CHECK(sc_revtab_match(&t, TCU_PID, 0, BRAKE, MSG_IMMOBILIZE, NULL) == SC_DENY);
    SC_CHECK(sc_revtab_match(&t, TCU_PID, 0, BRAKE, MSG_STATUS, NULL) == SC_DENY);
    SC_CHECK(sc_revtab_match(&t, AEB_PID, 0, BRAKE, MSG_STATUS, NULL) == SC_ALLOW);
    return 0;
}

static int type_id_entry_matches_any_pid_of_that_type(void)
{
    sc_revtab_init(&t);
    sc_rev_entry_t e = entry(SC_ANY_NODE, TCU_TYPE, BRAKE, SC_ANY_MSG);
    SC_CHECK(sc_revtab_add(&t, &e) == 0);
    SC_CHECK(sc_revtab_match(&t, 9999, TCU_TYPE, BRAKE, MSG_STATUS, NULL) == SC_DENY);
    SC_CHECK(sc_revtab_match(&t, 9999, TCU_TYPE + 1, BRAKE, MSG_STATUS, NULL) == SC_ALLOW);
    return 0;
}

static int rejects_entry_that_would_cut_every_client(void)
{
    sc_revtab_init(&t);
    sc_rev_entry_t e = entry(SC_ANY_NODE, SC_ANY_TYPE, BRAKE, SC_ANY_MSG);
    SC_CHECK(sc_revtab_add(&t, &e) == -1);
    SC_CHECK(t.count == 0);
    SC_CHECK(sc_revtab_match(&t, AEB_PID, 0, BRAKE, MSG_STATUS, NULL) == SC_ALLOW);
    return 0;
}

static int rejects_wildcard_destination(void)
{
    sc_revtab_init(&t);
    sc_rev_entry_t e = entry(TCU_PID, SC_ANY_TYPE, 0, SC_ANY_MSG);
    SC_CHECK(sc_revtab_add(&t, &e) == -1);
    SC_CHECK(t.count == 0);
    return 0;
}

static int duplicate_add_is_idempotent(void)
{
    sc_revtab_init(&t);
    sc_rev_entry_t e = entry(TCU_PID, SC_ANY_TYPE, BRAKE, MSG_IMMOBILIZE);
    SC_CHECK(sc_revtab_add(&t, &e) == 0);
    SC_CHECK(sc_revtab_add(&t, &e) == 0);
    SC_CHECK(t.count == 1);
    return 0;
}

static int full_table_rejects_new_entries(void)
{
    sc_revtab_init(&t);
    for (uint32_t i = 0; i < SC_REVTAB_MAX; i++) {
        sc_rev_entry_t e = entry((int32_t)(100 + i), SC_ANY_TYPE, BRAKE, SC_ANY_MSG);
        SC_CHECK(sc_revtab_add(&t, &e) == 0);
    }
    sc_rev_entry_t extra = entry(5000, SC_ANY_TYPE, BRAKE, SC_ANY_MSG);
    SC_CHECK(sc_revtab_add(&t, &extra) == -1);
    SC_CHECK(t.count == SC_REVTAB_MAX);
    return 0;
}

static int clear_restores_allow_and_versions_increase(void)
{
    uint32_t v0, v1, v2;
    sc_revtab_init(&t);
    (void)sc_revtab_match(&t, TCU_PID, 0, BRAKE, MSG_STATUS, &v0);
    sc_rev_entry_t e = entry(TCU_PID, SC_ANY_TYPE, BRAKE, SC_ANY_MSG);
    SC_CHECK(sc_revtab_add(&t, &e) == 0);
    SC_CHECK(sc_revtab_match(&t, TCU_PID, 0, BRAKE, MSG_STATUS, &v1) == SC_DENY);
    sc_revtab_clear(&t);
    SC_CHECK(sc_revtab_match(&t, TCU_PID, 0, BRAKE, MSG_STATUS, &v2) == SC_ALLOW);
    SC_CHECK(v1 > v0);
    SC_CHECK(v2 > v1);
    return 0;
}

static int uninitialised_table_reports_invalid(void)
{
    sc_revtab_t raw;
    memset(&raw, 0, sizeof raw);
    SC_CHECK(sc_revtab_match(&raw, TCU_PID, 0, BRAKE, MSG_STATUS, NULL) == SC_TABLE_INVALID);
    SC_CHECK(sc_revtab_match(NULL, TCU_PID, 0, BRAKE, MSG_STATUS, NULL) == SC_TABLE_INVALID);
    return 0;
}

static int reset_recovers_table_left_mid_write(void)
{
    uint32_t v_before, v_after;
    sc_revtab_init(&t);
    sc_rev_entry_t e = entry(TCU_PID, SC_ANY_TYPE, BRAKE, SC_ANY_MSG);
    SC_CHECK(sc_revtab_add(&t, &e) == 0);
    (void)sc_revtab_match(&t, TCU_PID, 0, BRAKE, MSG_STATUS, &v_before);
    t.seq |= 1u;                                    /* writer died mid-update */
    SC_CHECK(sc_revtab_match(&t, AEB_PID, 0, BRAKE, MSG_STATUS, NULL) == SC_TABLE_INVALID);
    sc_revtab_reset(&t);                            /* restarted response manager */
    SC_CHECK(sc_revtab_match(&t, TCU_PID, 0, BRAKE, MSG_STATUS, &v_after) == SC_ALLOW);
    SC_CHECK(v_after > v_before);                   /* guards see a newer table */
    return 0;
}

static int reset_initialises_a_fresh_object(void)
{
    sc_revtab_t raw;
    memset(&raw, 0, sizeof raw);
    sc_revtab_reset(&raw);
    SC_CHECK(sc_revtab_match(&raw, TCU_PID, 0, BRAKE, MSG_STATUS, NULL) == SC_ALLOW);
    return 0;
}

static int explicit_only_match_ignores_message_wildcards(void)
{
    sc_revtab_init(&t);
    sc_rev_entry_t whole_edge = entry(AEB_PID, SC_ANY_TYPE, BRAKE, SC_ANY_MSG);
    SC_CHECK(sc_revtab_add(&t, &whole_edge) == 0);
    /* a safety type is only cut by an entry that names it explicitly */
    SC_CHECK(sc_revtab_match_explicit(&t, AEB_PID, 0, BRAKE, MSG_IMMOBILIZE, NULL) == SC_ALLOW);
    sc_rev_entry_t exact = entry(AEB_PID, SC_ANY_TYPE, BRAKE, MSG_IMMOBILIZE);
    SC_CHECK(sc_revtab_add(&t, &exact) == 0);
    SC_CHECK(sc_revtab_match_explicit(&t, AEB_PID, 0, BRAKE, MSG_IMMOBILIZE, NULL) == SC_DENY);
    return 0;
}

int main(void)
{
    SC_RUN(remove_plan_drops_only_that_plans_entries);
    SC_RUN(entry_is_sixteen_bytes);
    SC_RUN(reset_recovers_table_left_mid_write);
    SC_RUN(reset_initialises_a_fresh_object);
    SC_RUN(explicit_only_match_ignores_message_wildcards);
    SC_RUN(empty_table_allows_everything);
    SC_RUN(exact_entry_denies_only_that_edge_and_type);
    SC_RUN(msg_wildcard_denies_whole_edge);
    SC_RUN(type_id_entry_matches_any_pid_of_that_type);
    SC_RUN(rejects_entry_that_would_cut_every_client);
    SC_RUN(rejects_wildcard_destination);
    SC_RUN(duplicate_add_is_idempotent);
    SC_RUN(full_table_rejects_new_entries);
    SC_RUN(clear_restores_allow_and_versions_increase);
    SC_RUN(uninitialised_table_reports_invalid);
    return SC_SUMMARY();
}
