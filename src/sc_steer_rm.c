/* sc_steer_rm.c - steering actuator server (safety sink).
 * STEER_REQ (AEB lane keep, safety), STEER_STATUS (infotainment),
 * MRM_ENGAGE (resp): hold the wheel straight and ignore AEB commands. */
#include <errno.h>
#include "sc_common.h"
#include "sc_guard.h"

typedef struct {
    int32_t  angle_x100;
    uint32_t steer_reqs;
    int      mrm;
} steer_state_t;

static void handle(void *ctx, const struct _msg_info *info, const sc_msg_t *m, sc_reply_t *r)
{
    steer_state_t *s = ctx;
    (void)info;
    switch (m->hdr.type) {
    case SC_MSG_STEER_REQ:
        s->steer_reqs++;
        if (!s->mrm)
            s->angle_x100 = m->v[0];
        r->v[0] = s->angle_x100;
        break;
    case SC_MSG_STEER_STATUS:
        r->v[0] = s->angle_x100;
        r->v[1] = (int32_t)s->steer_reqs;
        break;
    case SC_MSG_MRM_ENGAGE:
        if (!s->mrm)
            sc_log("MRM ENGAGED: steering held at 0 deg, AEB commands ignored");
        s->mrm = 1;
        s->angle_x100 = 0;
        break;
    default:
        r->status = ENOSYS;
    }
}

int main(void)
{
    static steer_state_t state;
    sc_server_t srv;

    sc_log_init(SC_NODE_STEER);
    if (sc_server_init(&srv, SC_NODE_STEER) != 0)
        return 1;
    sc_log("ready");
    sc_server_run(&srv, handle, &state);
    return 1;
}
