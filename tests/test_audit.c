/* test_audit.c - SHA-256 and the hash-chained audit log. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "sc_test.h"
#include "sc_audit.h"

#define LOG "test_audit.tmp"

static void hex(const uint8_t h[32], char out[65])
{
    for (int i = 0; i < 32; i++)
        sprintf(out + 2 * i, "%02x", h[i]);
}

static int sha_is(const void *d, size_t n, const char *expect)
{
    uint8_t h[32];
    char s[65];
    sc_sha256(d, n, h);
    hex(h, s);
    return strcmp(s, expect) == 0;
}

static int sha256_nist_vectors(void)
{
    SC_CHECK(sha_is("", 0, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
    SC_CHECK(sha_is("abc", 3, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    const char *m448 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    SC_CHECK(sha_is(m448, strlen(m448),
                    "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"));
    static char million[1000000];
    memset(million, 'a', sizeof million);
    SC_CHECK(sha_is(million, sizeof million,
                    "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"));
    return 0;
}

static int write_chain(void)
{
    sc_audit_t a;
    if (sc_audit_open(&a, LOG) != 0)
        return -1;
    sc_audit_append(&a, 100, "ALERT", "rule=1 suspect=sc_tcu_app");
    sc_audit_append(&a, 200, "PLAN", "CUT sc_tcu_app->sc_brake_rm IMMOBILIZE");
    sc_audit_append(&a, 300, "VERIFIED", "plan=1");
    sc_audit_close(&a);
    return 0;
}

static char lines[3][512];

static int load_lines(void)
{
    FILE *f = fopen(LOG, "r");
    if (f == NULL)
        return -1;
    for (int i = 0; i < 3; i++)
        if (fgets(lines[i], sizeof lines[i], f) == NULL) {
            fclose(f);
            return -1;
        }
    fclose(f);
    return 0;
}

static void store_lines(const int *order, int n)
{
    FILE *f = fopen(LOG, "w");
    for (int i = 0; i < n; i++)
        fputs(lines[order[i]], f);
    fclose(f);
}

static int valid_chain_verifies(void)
{
    long bad = -2;
    uint8_t head[32];
    SC_CHECK(write_chain() == 0);
    SC_CHECK(sc_audit_verify_file(LOG, &bad, head) == 3);
    SC_CHECK(bad == -1);
    return 0;
}

static int flipped_byte_is_detected_at_its_record(void)
{
    long bad;
    SC_CHECK(write_chain() == 0 && load_lines() == 0);
    char *p = strstr(lines[1], "IMMOBILIZE");
    p[0] = 'J';                                     /* edit the PLAN record */
    int all[] = { 0, 1, 2 };
    store_lines(all, 3);
    SC_CHECK(sc_audit_verify_file(LOG, &bad, NULL) == -1);
    SC_CHECK(bad == 2);                             /* 1-based line number */
    return 0;
}

static int deleted_record_is_detected(void)
{
    long bad;
    SC_CHECK(write_chain() == 0 && load_lines() == 0);
    int order[] = { 0, 2 };
    store_lines(order, 2);
    SC_CHECK(sc_audit_verify_file(LOG, &bad, NULL) == -1);
    SC_CHECK(bad == 2);
    return 0;
}

static int reordered_records_are_detected(void)
{
    long bad;
    SC_CHECK(write_chain() == 0 && load_lines() == 0);
    int order[] = { 0, 2, 1 };
    store_lines(order, 3);
    SC_CHECK(sc_audit_verify_file(LOG, &bad, NULL) == -1);
    SC_CHECK(bad == 2);
    return 0;
}

static int truncation_is_only_caught_against_the_anchored_head(void)
{
    long bad;
    uint8_t full_head[32], cut_head[32];
    SC_CHECK(write_chain() == 0 && load_lines() == 0);
    SC_CHECK(sc_audit_verify_file(LOG, &bad, full_head) == 3);
    int order[] = { 0, 1 };
    store_lines(order, 2);
    SC_CHECK(sc_audit_verify_file(LOG, &bad, cut_head) == 2);   /* still self-consistent */
    SC_CHECK(memcmp(full_head, cut_head, 32) != 0);              /* but the head differs */
    return 0;
}

static int separators_in_fields_are_neutralised(void)
{
    sc_audit_t a;
    long bad;
    SC_CHECK(sc_audit_open(&a, LOG) == 0);
    SC_CHECK(sc_audit_append(&a, 1, "EV|X", "a|b\nc") == 0);
    sc_audit_close(&a);
    SC_CHECK(sc_audit_verify_file(LOG, &bad, NULL) == 1);
    SC_CHECK(load_lines() != 0);                                 /* exactly one line */
    FILE *f = fopen(LOG, "r");
    char buf[512];
    SC_CHECK(fgets(buf, sizeof buf, f) != NULL);
    fclose(f);
    SC_CHECK(strstr(buf, "|EV_X|a_b_c|") != NULL);
    return 0;
}

static int reopening_continues_the_chain(void)
{
    sc_audit_t a;
    long bad;
    SC_CHECK(write_chain() == 0);                     /* 3 records */
    SC_CHECK(sc_audit_open_append(&a, LOG) == 3);     /* resumes after record 3 */
    SC_CHECK(sc_audit_append(&a, 400, "START", "restart") == 0);
    sc_audit_close(&a);
    SC_CHECK(sc_audit_verify_file(LOG, &bad, NULL) == 4);
    return 0;
}

static int reopening_a_broken_log_keeps_it_aside(void)
{
    sc_audit_t a;
    long bad;
    SC_CHECK(write_chain() == 0 && load_lines() == 0);
    int order[] = { 0, 2 };
    store_lines(order, 2);                            /* broken chain */
    SC_CHECK(sc_audit_open_append(&a, LOG) == 0);     /* fresh chain */
    sc_audit_close(&a);
    FILE *f = fopen(LOG ".broken", "r");
    SC_CHECK(f != NULL);                              /* evidence preserved */
    fclose(f);
    remove(LOG ".broken");
    SC_CHECK(sc_audit_verify_file(LOG, &bad, NULL) == 0);
    return 0;
}

static int record_format_is_deterministic(void)
{
    uint8_t prev[32] = { 0 }, h1[32], h2[32];
    char b1[512], b2[512];
    SC_CHECK(sc_audit_format(b1, sizeof b1, 7, 42, "E", "p", prev, h1) > 0);
    SC_CHECK(sc_audit_format(b2, sizeof b2, 7, 42, "E", "p", prev, h2) > 0);
    SC_CHECK(strcmp(b1, b2) == 0 && memcmp(h1, h2, 32) == 0);
    return 0;
}

int main(void)
{
    SC_RUN(sha256_nist_vectors);
    SC_RUN(valid_chain_verifies);
    SC_RUN(flipped_byte_is_detected_at_its_record);
    SC_RUN(deleted_record_is_detected);
    SC_RUN(reordered_records_are_detected);
    SC_RUN(truncation_is_only_caught_against_the_anchored_head);
    SC_RUN(separators_in_fields_are_neutralised);
    SC_RUN(reopening_continues_the_chain);
    SC_RUN(reopening_a_broken_log_keeps_it_aside);
    SC_RUN(record_format_is_deterministic);
    remove(LOG);
    return SC_SUMMARY();
}
