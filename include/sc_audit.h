/*
 * sc_audit.h - tamper-evident audit log (SHA-256 hash chain).
 *
 * One text record per line:  seq|ts_ns|event|payload|prev_hash|hash
 * hash = SHA-256("seq|ts_ns|event|payload|prev_hash"), prev_hash of the first
 * record is 64 zeros. Editing, deleting or reordering a record breaks the
 * chain at that record. Truncating the tail keeps a valid chain; it is only
 * detected by comparing the head hash with an anchored copy (the response
 * manager prints the head after every record).
 */
#ifndef SC_AUDIT_H
#define SC_AUDIT_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

typedef struct {
    uint32_t state[8];
    uint64_t bits;
    uint8_t  buf[64];
    size_t   used;
} sc_sha256_ctx_t;

void sc_sha256_init(sc_sha256_ctx_t *c);
void sc_sha256_update(sc_sha256_ctx_t *c, const void *data, size_t len);
void sc_sha256_final(sc_sha256_ctx_t *c, uint8_t out[32]);
void sc_sha256(const void *data, size_t len, uint8_t out[32]);

typedef struct {
    FILE    *f;
    uint64_t seq;          /* last written sequence number */
    uint8_t  head[32];     /* hash of the last record */
} sc_audit_t;

/* Formats one record (with trailing newline) into buf; returns its length or
 * -1. '|' and line breaks inside event/payload are replaced with '_'. */
int  sc_audit_format(char *buf, size_t len, uint64_t seq, uint64_t ts_ns, const char *event,
                     const char *payload, const uint8_t prev[32], uint8_t hash_out[32]);
int  sc_audit_open(sc_audit_t *a, const char *path);      /* starts a new chain */
/* Continue an existing log (returns the number of records resumed). A broken
 * log is renamed to <path>.broken (kept as evidence) and a new chain starts.
 * Returns -1 on error. */
long sc_audit_open_append(sc_audit_t *a, const char *path);
int  sc_audit_append(sc_audit_t *a, uint64_t ts_ns, const char *event, const char *payload);
void sc_audit_close(sc_audit_t *a);
void sc_audit_hex(const uint8_t h[32], char out[65]);

/* Returns the number of valid records, or -1 with *bad_line = first bad
 * 1-based line. *bad_line is -1 on success. head (optional) gets the last hash. */
long sc_audit_verify_file(const char *path, long *bad_line, uint8_t head[32]);

#endif /* SC_AUDIT_H */
