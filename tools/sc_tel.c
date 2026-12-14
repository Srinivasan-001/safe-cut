/* sc_tel.c - read guard telemetry (used by scripts/m1_check.sh).
 *
 *   sc_tel dump
 *   sc_tel count <server> <client> <MSG> accepted|denied|undeclared  -> a number
 *       accepted/denied count flows from the client node (any pid);
 *       undeclared counts refusals attributed to the client's session (helpers);
 *       refused traffic is aggregated per sender under <MSG> = ANY.
 *   sc_tel version <server>                                -> table version ACKed by the guard
 */
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include "sc_common.h"
#include "sc_guard.h"

static const sc_tel_t *map_tel(const char *server)
{
    char name[80];
    snprintf(name, sizeof name, SC_TEL_SHM_FMT, server);
    int fd = shm_open(name, O_RDONLY, 0);
    if (fd == -1)
        return NULL;
    const sc_tel_t *t = mmap(NULL, sizeof *t, PROT_READ, MAP_SHARED, fd, 0);
    close(fd);
    return (t == MAP_FAILED || t->magic != SC_TEL_MAGIC) ? NULL : t;
}

static void dump(void)
{
    char client[64];
    for (int n = SC_NODE_NONE + 1; n < SC_NODE_COUNT; n++) {
        const sc_tel_t *t = map_tel(sc_node_name((sc_node_t)n));
        if (t == NULL)
            continue;
        printf("%s (pid %d) table_version=%u guard_calls=%llu\n", sc_node_name((sc_node_t)n),
               t->pid, t->table_version, (unsigned long long)t->guard_calls);
        for (uint32_t i = 0; i < t->nflows && i < SC_TEL_MAX_FLOWS; i++) {
            const sc_tel_flow_t *f = &t->flows[i];
            if (f->src_node != SC_NODE_NONE)
                snprintf(client, sizeof client, "%s", sc_node_name((sc_node_t)f->src_node));
            else
                snprintf(client, sizeof client, "pid%d(%s)", f->src_pid,
                         sc_node_name((sc_node_t)f->attrib_node));
            printf("  %-22s %-14s accepted=%u denied=%u undeclared=%u\n", client,
                   f->msg_type ? sc_msg_name(f->msg_type) : "(refused)", f->accepted, f->denied, f->denied_undeclared);
        }
    }
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "dump") == 0) {
        dump();
        return 0;
    }
    if (argc == 3 && strcmp(argv[1], "version") == 0) {
        const sc_tel_t *t = map_tel(argv[2]);
        printf("%u\n", t ? t->table_version : 0u);
        return t ? 0 : 1;
    }
    if (argc == 6 && strcmp(argv[1], "count") == 0) {
        const sc_tel_t *t = map_tel(argv[2]);
        sc_node_t client = sc_node_from_name(argv[3]);
        uint16_t type = strcmp(argv[4], "ANY") == 0 ? 0 : sc_msg_from_name(argv[4]);
        uint32_t total = 0;
        for (uint32_t i = 0; t && i < t->nflows && i < SC_TEL_MAX_FLOWS; i++) {
            const sc_tel_flow_t *f = &t->flows[i];
            if (f->msg_type != type)
                continue;
            if (strcmp(argv[5], "undeclared") == 0) {
                if (f->attrib_node == client)
                    total += f->denied_undeclared;
            } else if (f->src_node == client) {
                total += strcmp(argv[5], "denied") == 0 ? f->denied : f->accepted;
            }
        }
        printf("%u\n", total);
        return 0;
    }
    fprintf(stderr, "usage: sc_tel dump | version <server> | "
                    "count <server> <client> <MSG> accepted|denied|undeclared\n");
    return 2;
}
