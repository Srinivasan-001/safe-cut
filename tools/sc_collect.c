/* sc_collect.c - build the SAFE-CUT interaction graph from kernel state.
 *
 * For every running sc_* process, walk its connection ids with
 * ConnectServerInfo() (both the fd range and the side-channel range). Each
 * connection names the server process at the other end, as known to the
 * kernel - not as declared by any configuration. Edges to non-SAFE-CUT
 * servers (procnto, slogger2, ...) are reported separately as external.
 * Message types are added from the guards' telemetry (types actually seen).
 *
 * Output: JSON on stdout, consumed by host/graph_diff.py. */
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/neutrino.h>
#include "sc_common.h"
#include "sc_guard.h"

#define MAX_PROCS 64
#define MAX_EDGES 256
#define MAX_TYPES 8

typedef struct { pid_t pid; char name[64]; } proc_t;
typedef struct {
    char     from[64], to[64];
    uint16_t types[MAX_TYPES];
    unsigned ntypes;
} edge_t;

static proc_t procs[MAX_PROCS];
static unsigned nprocs;
static edge_t edges[MAX_EDGES], ext[MAX_EDGES];
static unsigned nedges, next_;

static const char *proc_name(pid_t pid)
{
    for (unsigned i = 0; i < nprocs; i++)
        if (procs[i].pid == pid)
            return procs[i].name;
    return NULL;
}

static edge_t *add_edge(edge_t *arr, unsigned *n, const char *from, const char *to)
{
    for (unsigned i = 0; i < *n; i++)
        if (strcmp(arr[i].from, from) == 0 && strcmp(arr[i].to, to) == 0)
            return &arr[i];
    if (*n >= MAX_EDGES)
        return NULL;
    edge_t *e = &arr[(*n)++];
    memset(e, 0, sizeof *e);
    snprintf(e->from, sizeof e->from, "%s", from);
    snprintf(e->to, sizeof e->to, "%s", to);
    return e;
}

static void scan_processes(void)
{
    for (int n = SC_NODE_NONE + 1; n < SC_NODE_COUNT && nprocs < MAX_PROCS; n++) {
        if (n == SC_NODE_BENCH)
            continue;
        pid_t pid = sc_node_pid((sc_node_t)n);
        if (pid == -1)
            continue;
        procs[nprocs].pid = pid;
        snprintf(procs[nprocs].name, sizeof procs[nprocs].name, "%s", sc_node_name((sc_node_t)n));
        nprocs++;
    }
}

static void walk_connections(const proc_t *p, int first, int limit)
{
    struct _server_info info;
    for (int coid = first;;) {
        int found = ConnectServerInfo(p->pid, coid, &info);
        if (found == -1 || found >= limit)
            return;
        if (info.pid != p->pid) {
            const char *server = proc_name(info.pid);
            if (server != NULL) {
                add_edge(edges, &nedges, p->name, server);
            } else {
                char ename[64];
                if (sc_pid_name(info.pid, ename, sizeof ename) != 0)
                    snprintf(ename, sizeof ename, "pid%d", (int)info.pid);
                add_edge(ext, &next_, p->name, ename);
            }
        }
        coid = found + 1;
    }
}

static void annotate_types_from_telemetry(void)
{
    for (unsigned s = 0; s < nprocs; s++) {
        char shm[80];
        snprintf(shm, sizeof shm, SC_TEL_SHM_FMT, procs[s].name);
        int fd = shm_open(shm, O_RDONLY, 0);
        if (fd == -1)
            continue;
        const sc_tel_t *t = mmap(NULL, sizeof *t, PROT_READ, MAP_SHARED, fd, 0);
        close(fd);
        if (t == MAP_FAILED)
            continue;
        if (t->magic == SC_TEL_MAGIC && t->pid == procs[s].pid) {
            for (uint32_t i = 0; i < t->nflows && i < SC_TEL_MAX_FLOWS; i++) {
                const sc_tel_flow_t *f = &t->flows[i];
                const char *client = f->src_node != SC_NODE_NONE
                                   ? proc_name(sc_node_pid((sc_node_t)f->src_node)) : NULL;
                if (client == NULL || f->accepted == 0)
                    continue;
                edge_t *e = add_edge(edges, &nedges, client, procs[s].name);
                if (e != NULL && e->ntypes < MAX_TYPES)
                    e->types[e->ntypes++] = f->msg_type;
            }
        }
        munmap((void *)t, sizeof *t);
    }
}

static void print_edges(const char *key, const edge_t *arr, unsigned n, int with_types)
{
    printf("  \"%s\": [", key);
    for (unsigned i = 0; i < n; i++) {
        printf("%s\n    {\"from\": \"%s\", \"to\": \"%s\"", i ? "," : "", arr[i].from, arr[i].to);
        if (with_types && arr[i].ntypes > 0) {
            printf(", \"types\": [");
            for (unsigned k = 0; k < arr[i].ntypes; k++)
                printf("%s\"%s\"", k ? ", " : "", sc_msg_name(arr[i].types[k]));
            printf("]");
        }
        printf("}");
    }
    printf("%s]", n ? "\n  " : "");
}

int main(void)
{
    scan_processes();
    for (unsigned i = 0; i < nprocs; i++) {
        walk_connections(&procs[i], 0, (int)_NTO_SIDE_CHANNEL);
        walk_connections(&procs[i], (int)_NTO_SIDE_CHANNEL, 0x7fffffff);
    }
    annotate_types_from_telemetry();

    printf("{\n  \"collected_ns\": %llu,\n  \"nodes\": [", (unsigned long long)sc_now_ns());
    for (unsigned i = 0; i < nprocs; i++)
        printf("%s\n    {\"name\": \"%s\", \"pid\": %d}", i ? "," : "", procs[i].name,
               (int)procs[i].pid);
    printf("%s],\n", nprocs ? "\n  " : "");
    print_edges("edges", edges, nedges, 1);
    printf(",\n");
    print_edges("external_edges", ext, next_, 0);
    printf("\n}\n");
    fprintf(stderr, "sc_collect: %u processes, %u edges, %u external edges\n",
            nprocs, nedges, next_);
    return nprocs ? 0 : 1;
}
