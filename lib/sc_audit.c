/* sc_audit.c - SHA-256 (FIPS 180-4) and the hash-chained audit log. */
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include "sc_audit.h"

static const uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void block(sc_sha256_ctx_t *c, const uint8_t *p)
{
    uint32_t w[64], s[8];
    for (int i = 0; i < 16; i++)
        w[i] = (uint32_t)p[4 * i] << 24 | (uint32_t)p[4 * i + 1] << 16 |
               (uint32_t)p[4 * i + 2] << 8 | p[4 * i + 3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ROR(w[i - 15], 7) ^ ROR(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ROR(w[i - 2], 17) ^ ROR(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    memcpy(s, c->state, sizeof s);
    for (int i = 0; i < 64; i++) {
        uint32_t t1 = s[7] + (ROR(s[4], 6) ^ ROR(s[4], 11) ^ ROR(s[4], 25)) +
                      ((s[4] & s[5]) ^ (~s[4] & s[6])) + K[i] + w[i];
        uint32_t t2 = (ROR(s[0], 2) ^ ROR(s[0], 13) ^ ROR(s[0], 22)) +
                      ((s[0] & s[1]) ^ (s[0] & s[2]) ^ (s[1] & s[2]));
        memmove(&s[1], &s[0], 7 * sizeof s[0]);
        s[4] += t1;
        s[0] = t1 + t2;
    }
    for (int i = 0; i < 8; i++)
        c->state[i] += s[i];
}

void sc_sha256_init(sc_sha256_ctx_t *c)
{
    static const uint32_t iv[8] = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };
    memcpy(c->state, iv, sizeof iv);
    c->bits = 0;
    c->used = 0;
}

void sc_sha256_update(sc_sha256_ctx_t *c, const void *data, size_t len)
{
    const uint8_t *p = data;
    c->bits += (uint64_t)len * 8u;
    while (len > 0) {
        size_t n = 64 - c->used < len ? 64 - c->used : len;
        memcpy(c->buf + c->used, p, n);
        c->used += n;
        p += n;
        len -= n;
        if (c->used == 64) {
            block(c, c->buf);
            c->used = 0;
        }
    }
}

void sc_sha256_final(sc_sha256_ctx_t *c, uint8_t out[32])
{
    uint64_t bits = c->bits;
    uint8_t pad = 0x80, zero = 0, len[8];
    sc_sha256_update(c, &pad, 1);
    while (c->used != 56)
        sc_sha256_update(c, &zero, 1);
    for (int i = 0; i < 8; i++)
        len[i] = (uint8_t)(bits >> (56 - 8 * i));
    sc_sha256_update(c, len, 8);
    for (int i = 0; i < 8; i++)
        for (int k = 0; k < 4; k++)
            out[4 * i + k] = (uint8_t)(c->state[i] >> (24 - 8 * k));
}

void sc_sha256(const void *data, size_t len, uint8_t out[32])
{
    sc_sha256_ctx_t c;
    sc_sha256_init(&c);
    sc_sha256_update(&c, data, len);
    sc_sha256_final(&c, out);
}

void sc_audit_hex(const uint8_t h[32], char out[65])
{
    static const char d[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        out[2 * i] = d[h[i] >> 4];
        out[2 * i + 1] = d[h[i] & 15];
    }
    out[64] = '\0';
}

static void sanitize(char *dst, size_t len, const char *src)
{
    size_t i = 0;
    for (; src && src[i] && i + 1 < len; i++)
        dst[i] = (src[i] == '|' || src[i] == '\n' || src[i] == '\r') ? '_' : src[i];
    dst[i] = '\0';
}

int sc_audit_format(char *buf, size_t len, uint64_t seq, uint64_t ts_ns, const char *event,
                    const char *payload, const uint8_t prev[32], uint8_t hash_out[32])
{
    char ev[64], pl[256], ph[65], hh[65];
    sanitize(ev, sizeof ev, event);
    sanitize(pl, sizeof pl, payload);
    sc_audit_hex(prev, ph);
    int n = snprintf(buf, len, "%" PRIu64 "|%" PRIu64 "|%s|%s|%s", seq, ts_ns, ev, pl, ph);
    if (n < 0 || (size_t)n + 66 >= len)
        return -1;
    sc_sha256(buf, (size_t)n, hash_out);
    sc_audit_hex(hash_out, hh);
    return n + snprintf(buf + n, len - (size_t)n, "|%s\n", hh);
}

int sc_audit_open(sc_audit_t *a, const char *path)
{
    memset(a, 0, sizeof *a);
    a->f = fopen(path, "w");
    return a->f ? 0 : -1;
}

long sc_audit_open_append(sc_audit_t *a, const char *path)
{
    long bad;
    uint8_t head[32];
    memset(a, 0, sizeof *a);
    long n = sc_audit_verify_file(path, &bad, head);
    if (n < 0 && bad > 0) {                      /* exists but broken: keep it aside */
        char aside[512];
        snprintf(aside, sizeof aside, "%s.broken", path);
        rename(path, aside);
        n = 0;
    }
    if (n < 0)
        n = 0;                                   /* no log yet */
    a->f = fopen(path, n > 0 ? "a" : "w");
    if (a->f == NULL)
        return -1;
    a->seq = (uint64_t)n;
    if (n > 0)
        memcpy(a->head, head, 32);
    return n;
}

int sc_audit_append(sc_audit_t *a, uint64_t ts_ns, const char *event, const char *payload)
{
    char line[512];
    uint8_t h[32];
    if (a->f == NULL ||
        sc_audit_format(line, sizeof line, a->seq + 1, ts_ns, event, payload, a->head, h) < 0)
        return -1;
    if (fputs(line, a->f) == EOF || fflush(a->f) != 0 || fsync(fileno(a->f)) != 0)
        return -1;
    a->seq++;
    memcpy(a->head, h, 32);
    return 0;
}

void sc_audit_close(sc_audit_t *a)
{
    if (a->f)
        fclose(a->f);
    a->f = NULL;
}

static int unhex(const char *s, uint8_t out[32])
{
    for (int i = 0; i < 32; i++) {
        unsigned v;
        if (sscanf(s + 2 * i, "%2x", &v) != 1)
            return -1;
        out[i] = (uint8_t)v;
    }
    return 0;
}

long sc_audit_verify_file(const char *path, long *bad_line, uint8_t head[32])
{
    FILE *f = fopen(path, "r");
    char line[600];
    uint8_t prev[32] = { 0 }, want[32], got[32], claimed_prev[32];
    long n = 0;
    *bad_line = -1;
    if (f == NULL) {
        *bad_line = 0;
        return -1;
    }
    while (fgets(line, sizeof line, f) != NULL) {
        n++;
        line[strcspn(line, "\n")] = '\0';
        char *hash = strrchr(line, '|');
        uint64_t seq = 0;
        if (hash == NULL || strlen(hash + 1) != 64 || unhex(hash + 1, want) != 0)
            goto bad;
        *hash = '\0';
        char *ph = strrchr(line, '|');
        if (ph == NULL || strlen(ph + 1) != 64 || unhex(ph + 1, claimed_prev) != 0 ||
            memcmp(claimed_prev, prev, 32) != 0 || sscanf(line, "%" SCNu64, &seq) != 1 ||
            seq != (uint64_t)n)
            goto bad;
        sc_sha256(line, strlen(line), got);
        if (memcmp(got, want, 32) != 0)
            goto bad;
        memcpy(prev, got, 32);
    }
    fclose(f);
    if (head)
        memcpy(head, prev, 32);
    return n;
bad:
    fclose(f);
    *bad_line = n;
    return -1;
}
