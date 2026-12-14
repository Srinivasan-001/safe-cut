/* sc_ecall.c - emergency call (UN R144) safety function.
 * Server for CRASH (from sensor_sim); client of modem_rm (GNSS_GET, ECALL_TRIGGER). */
#include <errno.h>
#include <string.h>
#include "sc_common.h"
#include "sc_guard.h"

typedef struct {
    int coid_modem;
} ecall_state_t;

static void handle(void *ctx, const struct _msg_info *info, const sc_msg_t *m, sc_reply_t *r)
{
    ecall_state_t *s = ctx;
    sc_reply_t fix;
    (void)info;

    if (m->hdr.type != SC_MSG_CRASH) {
        r->status = ENOSYS;
        return;
    }
    sc_log("CRASH severity=%d: starting eCall", m->v[0]);
    if (s->coid_modem == -1)
        s->coid_modem = sc_connect(SC_NODE_MODEM, 0);
    if (s->coid_modem == -1) {
        sc_log("eCall FAILED: modem unreachable");
        r->status = EHOSTUNREACH;
        return;
    }
    int err = sc_send_to(SC_NODE_MODEM, &s->coid_modem, SC_MSG_GNSS_GET, NULL, &fix);
    if (err != 0) {
        sc_log("eCall FAILED: GNSS_GET -> %s", strerror(err));
        r->status = err;
        return;
    }
    int32_t v[4] = { fix.v[0], fix.v[1], m->v[0], 0 };
    err = sc_send_to(SC_NODE_MODEM, &s->coid_modem, SC_MSG_ECALL_TRIGGER, v, NULL);
    sc_log("eCall %s", err ? strerror(err) : "DELIVERED");
    r->status = err;
}

int main(void)
{
    static ecall_state_t state = { .coid_modem = -1 };
    sc_server_t srv;

    sc_log_init(SC_NODE_ECALL);
    if (sc_server_init(&srv, SC_NODE_ECALL) != 0)
        return 1;
    state.coid_modem = sc_connect(SC_NODE_MODEM, 5000);
    sc_log("ready (modem coid=%d)", state.coid_modem);
    sc_server_run(&srv, handle, &state);
    return 1;
}
