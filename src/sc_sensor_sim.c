/* sc_sensor_sim.c - wheel speed / radar / crash sensor simulator (client).
 * Sends SENSOR_FRAME to AEB every period; the obstacle repeatedly approaches
 * from 40 m to 2 m so AEB braking is exercised continuously.
 * Usage: sc_sensor_sim [-p period_ms] [-c crash_after_s] */
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "sc_common.h"

#define APPROACH_FRAMES   250   /* one approach cycle = 250 frames */

int main(int argc, char **argv)
{
    unsigned period_ms = 20, crash_after_s = 0;
    int opt, last_err = -1, last_crash_err = -1, crashed = 0;

    while ((opt = getopt(argc, argv, "p:c:")) != -1) {
        if (opt == 'p') period_ms = (unsigned)atoi(optarg);
        else if (opt == 'c') crash_after_s = (unsigned)atoi(optarg);
    }
    sc_log_init(SC_NODE_SENSOR);
    int coid_aeb = sc_connect(SC_NODE_AEB, 10000);
    int coid_ecall = sc_connect(SC_NODE_ECALL, 10000);
    if (coid_aeb == -1) {
        sc_log("cannot reach AEB");
        return 1;
    }
    sc_log("ready (period %u ms, crash after %u s)", period_ms, crash_after_s);

    /* The sensor owns the plant: it integrates speed under the MRM deceleration
     * that the brake actuator publishes. */
    sc_vstate_t *vs = sc_vstate_map();
    int32_t speed = SC_CRUISE_CMS;
    if (vs != NULL) {
        vs->mrm_active = 0;
        vs->standstill_ns = 0;
        __atomic_store_n(&vs->speed_cms, speed, __ATOMIC_RELEASE);
        __atomic_store_n(&vs->magic, SC_VSTATE_MAGIC, __ATOMIC_RELEASE);
    }

    uint64_t start = sc_now_ns();
    for (uint32_t frame = 0;; frame++) {
        if (vs != NULL && __atomic_load_n(&vs->mrm_active, __ATOMIC_ACQUIRE) && speed > 0) {
            speed -= (int32_t)((int64_t)vs->mrm_decel_x100 * period_ms / 1000);
            if (speed <= 0) {
                speed = 0;
                vs->standstill_ns = sc_now_ns();
                sc_log("vehicle at standstill (MRM complete)");
            }
            __atomic_store_n(&vs->speed_cms, speed, __ATOMIC_RELEASE);
        }
        int32_t dist_cm = speed == 0 ? 4000
                        : 4000 - (int32_t)(frame % APPROACH_FRAMES) * (3800 / APPROACH_FRAMES);
        int32_t v[4] = { speed, dist_cm, 0, 0 };
        int err = sc_send_to(SC_NODE_AEB, &coid_aeb, SC_MSG_SENSOR_FRAME, v, NULL);
        if (err != last_err)
            sc_log("SENSOR_FRAME -> %s", err ? strerror(err) : "OK");
        last_err = err;

        /* A crash notification is retried every frame until eCall accepts it. */
        if (crash_after_s && !crashed &&
            sc_now_ns() - start >= (uint64_t)crash_after_s * 1000000000ull) {
            int32_t c[4] = { 3, 0, 0, 0 };
            err = sc_send_to(SC_NODE_ECALL, &coid_ecall, SC_MSG_CRASH, c, NULL);
            if (err != last_crash_err)
                sc_log("CRASH event -> %s", err ? strerror(err) : "OK");
            last_crash_err = err;
            crashed = (err == 0);
        }
        sc_sleep_ms(period_ms);
    }
}
