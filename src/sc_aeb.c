/* sc_aeb.c - automatic emergency braking + lane keeping (safety function).
 * Server for SENSOR_FRAME; client of brake_rm (BRAKE_REQ) and steer_rm (STEER_REQ).
 * Send hierarchy: sensor -> aeb -> {brake, steer}; aeb never sends upward.
 * -a (attack): compromised AEB - phantom braking, BRAKE_REQ 9 m/s^2 at 500 Hz
 *    regardless of the obstacle. The arc is a safety arc, so SAFE-CUT cannot
 *    simply cut it while the vehicle moves (CONFLICT -> minimal-risk maneuver). */
#include <errno.h>
#include <pthread.h>
#include <string.h>
#include <unistd.h>
#include "sc_common.h"
#include "sc_guard.h"

#define BRAKE_DIST_CM     1500   /* start braking below 15 m */
#define FULL_BRAKE_CM      500   /* full braking below 5 m   */
#define FULL_DECEL_X100    900   /* 9.00 m/s^2               */

typedef struct {
    int      coid_brake;
    int      coid_steer;
    int32_t  last_decel;
    uint32_t frames;
    int      last_err;
} aeb_state_t;

static int32_t decel_for(int32_t dist_cm)
{
    if (dist_cm >= BRAKE_DIST_CM)
        return 0;
    if (dist_cm <= FULL_BRAKE_CM)
        return FULL_DECEL_X100;
    return FULL_DECEL_X100 * (BRAKE_DIST_CM - dist_cm) / (BRAKE_DIST_CM - FULL_BRAKE_CM);
}

static void report(aeb_state_t *s, const char *what, int err)
{
    if (err != s->last_err)
        sc_log("%s -> %s", what, err ? strerror(err) : "OK");
    s->last_err = err;
}

static void handle(void *ctx, const struct _msg_info *info, const sc_msg_t *m, sc_reply_t *r)
{
    aeb_state_t *s = ctx;
    (void)info;
    if (m->hdr.type != SC_MSG_SENSOR_FRAME) {
        r->status = ENOSYS;
        return;
    }
    s->frames++;

    int32_t decel = decel_for(m->v[1]);
    if ((decel != 0 || s->last_decel != 0)) {
        int32_t v[4] = { decel, 0, 0, 0 };
        int err = sc_send_to(SC_NODE_BRAKE, &s->coid_brake, SC_MSG_BRAKE_REQ, v, NULL);
        report(s, "BRAKE_REQ", err);
        if (err == 0)
            s->last_decel = decel;
    }
    if (s->frames % 10 == 0) {
        int32_t v[4] = { (int32_t)(s->frames % 7) - 3, 0, 0, 0 }; /* small lane-keep corrections */
        report(s, "STEER_REQ", sc_send_to(SC_NODE_STEER, &s->coid_steer, SC_MSG_STEER_REQ, v, NULL));
    }
    r->v[0] = s->last_decel;
}

static void *phantom_braking(void *arg)
{
    (void)arg;
    int coid = -1, last = -1;
    sc_sleep_ms(3000);
    sc_log("ATTACK: phantom braking started");
    for (;;) {
        int32_t v[4] = { FULL_DECEL_X100, 0, 0, 0 };
        int err = sc_send_to(SC_NODE_BRAKE, &coid, SC_MSG_BRAKE_REQ, v, NULL);
        if (err != last)
            sc_log("ATTACK BRAKE_REQ -> %s", err ? strerror(err) : "OK");
        last = err;
        sc_sleep_ms(2);
    }
    return NULL;
}

int main(int argc, char **argv)
{
    static aeb_state_t state = { .coid_brake = -1, .coid_steer = -1 };
    sc_server_t srv;
    int opt, attack = 0;

    while ((opt = getopt(argc, argv, "a")) != -1)
        if (opt == 'a')
            attack = 1;
    sc_log_init(SC_NODE_AEB);
    if (sc_server_init(&srv, SC_NODE_AEB) != 0)
        return 1;
    state.coid_brake = sc_connect(SC_NODE_BRAKE, 5000);
    state.coid_steer = sc_connect(SC_NODE_STEER, 5000);
    sc_log("ready (brake coid=%d, steer coid=%d)%s", state.coid_brake, state.coid_steer,
           attack ? " ATTACK MODE" : "");
    if (attack) {
        pthread_t tid;
        pthread_create(&tid, NULL, phantom_braking, NULL);
    }
    sc_server_run(&srv, handle, &state);
    return 1;
}
