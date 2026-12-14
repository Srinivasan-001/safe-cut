/* sc_brake_rm.c - brake actuator server (safety sink).
 * BRAKE_REQ (AEB, safety), IMMOBILIZE + BRAKE_STATUS (TCU), MRM_ENGAGE (resp).
 * Under a minimal-risk maneuver the actuator brings the vehicle to a
 * controlled stop at SC_MRM_DECEL and ignores AEB commands (which may come
 * from a compromised AEB); requests are still logged. */
#include <errno.h>
#include "sc_common.h"
#include "sc_guard.h"

#define MAX_DECEL_X100 1000   /* 10 m/s^2 actuator envelope */

typedef struct {
    int32_t      decel_x100;
    int32_t      immobilized;
    uint32_t     brake_reqs;
    int          mrm;
    sc_vstate_t *vs;
} brake_state_t;

static void handle(void *ctx, const struct _msg_info *info, const sc_msg_t *m, sc_reply_t *r)
{
    brake_state_t *s = ctx;
    switch (m->hdr.type) {
    case SC_MSG_BRAKE_REQ:
        s->brake_reqs++;
        if (s->mrm) {
            r->v[0] = s->decel_x100;               /* held by the MRM */
            break;
        }
    {
        int32_t d = m->v[0] < 0 ? 0 : m->v[0] > MAX_DECEL_X100 ? MAX_DECEL_X100 : m->v[0];
        if (d != s->decel_x100)
            sc_log("BRAKE_REQ decel=%d.%02d m/s^2 from pid %d", d / 100, d % 100, info->pid);
        s->decel_x100 = d;                          /* clamped to the actuator envelope */
    }
        r->v[0] = s->decel_x100;
        break;
    case SC_MSG_IMMOBILIZE:
        /* Local plausibility: never immobilize a moving vehicle, whoever asks. */
        if (s->vs == NULL)
            s->vs = sc_vstate_map();                 /* retry: it may exist now */
        /* Unknown vehicle state counts as moving (fail safe). */
        if (m->v[0] && (s->vs == NULL || s->vs->magic != SC_VSTATE_MAGIC ||
                        __atomic_load_n(&s->vs->speed_cms, __ATOMIC_ACQUIRE) > 0)) {
            sc_log("IMMOBILIZE refused while moving or state unknown (pid %d)", info->pid);
            r->status = EBUSY;
            r->v[0] = s->immobilized;
            break;
        }
        s->immobilized = m->v[0] ? 1 : 0;
        sc_log("IMMOBILIZE %s by pid %d", s->immobilized ? "ENGAGED" : "released", info->pid);
        r->v[0] = s->immobilized;
        break;
    case SC_MSG_BRAKE_STATUS:
        r->v[0] = s->decel_x100;
        r->v[1] = s->immobilized;
        r->v[2] = (int32_t)s->brake_reqs;
        break;
    case SC_MSG_MRM_ENGAGE:
        if (s->vs == NULL)
            s->vs = sc_vstate_map();
        if (s->vs == NULL || s->vs->magic != SC_VSTATE_MAGIC) {
            /* Cannot publish the deceleration: say so instead of "engaged". */
            sc_log("MRM ENGAGE FAILED: vehicle state unavailable");
            r->status = EIO;
            break;
        }
        if (!s->mrm) {
            s->mrm = 1;
            s->decel_x100 = SC_MRM_DECEL;
            s->vs->mrm_decel_x100 = SC_MRM_DECEL;
            s->vs->mrm_start_ns = sc_now_ns();
            __atomic_store_n(&s->vs->mrm_active, 1u, __ATOMIC_RELEASE);
            sc_log("MRM ENGAGED: controlled stop at %d.%02d m/s^2, AEB commands ignored",
                   SC_MRM_DECEL / 100, SC_MRM_DECEL % 100);
        }
        r->v[0] = s->decel_x100;
        break;
    default:
        r->status = ENOSYS;
    }
}

int main(void)
{
    static brake_state_t state;
    sc_server_t srv;

    sc_log_init(SC_NODE_BRAKE);
    state.vs = sc_vstate_map();
    if (sc_server_init(&srv, SC_NODE_BRAKE) != 0)
        return 1;
    sc_log("ready");
    sc_server_run(&srv, handle, &state);
    return 1;
}
