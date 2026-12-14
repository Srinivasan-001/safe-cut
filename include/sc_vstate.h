/*
 * sc_vstate.h - simulated vehicle state (the "plant"), shared memory
 * /safecut_vstate. sc_sensor_sim integrates speed; the brake server sets the
 * minimal-risk-maneuver deceleration; ids/resp_mgr read it to know whether the
 * vehicle is moving (moving-only safety chains apply only while it moves).
 */
#ifndef SC_VSTATE_H
#define SC_VSTATE_H

#include <stdint.h>

#define SC_VSTATE_SHM   "/safecut_vstate"
#define SC_VSTATE_MAGIC 0x53435653u /* "SCVS" */
#define SC_CRUISE_CMS   1500        /* 54 km/h */
#define SC_MRM_DECEL    200         /* 2.00 m/s^2 controlled stop */

typedef struct {
    uint32_t magic;
    int32_t  speed_cms;       /* written by sc_sensor_sim */
    uint32_t mrm_active;      /* written by sc_brake_rm on MRM_ENGAGE */
    int32_t  mrm_decel_x100;
    uint64_t mrm_start_ns;
    uint64_t standstill_ns;   /* when speed reached 0 under MRM */
} sc_vstate_t;

/* Map (creating if needed) the shared vehicle state; NULL on error. */
sc_vstate_t *sc_vstate_map(void);

#endif /* SC_VSTATE_H */
