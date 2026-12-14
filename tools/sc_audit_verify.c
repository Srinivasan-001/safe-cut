/* sc_audit_verify.c - check an audit log's hash chain.
 * Usage: sc_audit_verify <audit.log> [expected-head-hash]   exit 0 = intact */
#include <stdio.h>
#include <string.h>
#include "sc_audit.h"

int main(int argc, char **argv)
{
    long bad;
    uint8_t head[32];
    char hex[65];
    if (argc < 2) {
        fprintf(stderr, "usage: sc_audit_verify <audit.log> [head-hash]\n");
        return 2;
    }
    long n = sc_audit_verify_file(argv[1], &bad, head);
    if (n < 0) {
        printf("audit chain BROKEN at line %ld\n", bad);
        return 1;
    }
    sc_audit_hex(head, hex);
    if (argc > 2 && strcmp(argv[2], hex) != 0) {
        printf("audit chain intact (%ld records) but head %s != anchored %s (truncated?)\n",
               n, hex, argv[2]);
        return 1;
    }
    printf("audit chain intact: %ld records, head %s\n", n, hex);
    return 0;
}
