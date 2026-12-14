/* sc_modem_rm.c - shared cellular modem server.
 * Shared by a safety function (eCall: GNSS_GET, ECALL_TRIGGER) and non-safety
 * telematics (DATA_UPLINK) - the "shared server" case where killing a client
 * or the whole server is too blunt.
 * -S: stall every DATA_UPLINK for 1 s (tests that the receive-thread pool
 *     keeps eCall served while non-safety requests are slow). */
#include <errno.h>
#include <unistd.h>
#include "sc_common.h"
#include "sc_guard.h"

#define FIX_LAT 43464500  /* 43.4645 N (Waterloo, ON), deg * 1e6 */
#define FIX_LON -80520400

typedef struct {
    uint64_t uplink_bytes;   /* atomics: handlers run concurrently */
    uint32_t ecalls;
    int      stall;
} modem_state_t;

static void handle(void *ctx, const struct _msg_info *info, const sc_msg_t *m, sc_reply_t *r)
{
    modem_state_t *s = ctx;
    switch (m->hdr.type) {
    case SC_MSG_GNSS_GET:
        r->v[0] = FIX_LAT;
        r->v[1] = FIX_LON;
        break;
    case SC_MSG_ECALL_TRIGGER: {
        uint32_t n = __atomic_add_fetch(&s->ecalls, 1u, __ATOMIC_RELAXED);
        sc_log("eCall MSD transmitted (#%u) lat=%d lon=%d from pid %d",
               n, m->v[0], m->v[1], info->pid);
        r->v[0] = (int32_t)n;
        break;
    }
    case SC_MSG_DATA_UPLINK: {
        if (s->stall)
            sc_sleep_ms(1000);
        uint64_t b = __atomic_add_fetch(&s->uplink_bytes,
                                        (uint64_t)(m->v[0] > 0 ? m->v[0] : 0), __ATOMIC_RELAXED);
        r->v[0] = (int32_t)(b & 0x7fffffff);
        break;
    }
    default:
        r->status = ENOSYS;
    }
}

int main(int argc, char **argv)
{
    static modem_state_t state;
    sc_server_t srv;
    int opt;

    while ((opt = getopt(argc, argv, "S")) != -1)
        if (opt == 'S')
            state.stall = 1;
    sc_log_init(SC_NODE_MODEM);
    if (sc_server_init(&srv, SC_NODE_MODEM) != 0)
        return 1;
    srv.serialize_handlers = 0;       /* state is atomic; let eCall overtake */
    sc_log("ready%s", state.stall ? " (DATA_UPLINK stalls 1 s)" : "");
    sc_server_run(&srv, handle, &state);
    return 1;
}
