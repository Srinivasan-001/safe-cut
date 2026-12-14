/* sc_infotainment.c - infotainment unit (non-safety client).
 * Reads steering status (park-assist display) and uploads data via the modem. */
#include <string.h>
#include "sc_common.h"

int main(void)
{
    int last_st = -1, last_up = -1;

    sc_log_init(SC_NODE_INFOTAIN);
    int coid_steer = sc_connect(SC_NODE_STEER, 10000);
    int coid_modem = sc_connect(SC_NODE_MODEM, 10000);
    sc_log("ready");

    for (;;) {
        {
            int err = sc_send_to(SC_NODE_STEER, &coid_steer, SC_MSG_STEER_STATUS, NULL, NULL);
            if (err != last_st)
                sc_log("STEER_STATUS -> %s", err ? strerror(err) : "OK");
            last_st = err;
        }
        {
            int32_t v[4] = { 2048, 0, 0, 0 };
            int err = sc_send_to(SC_NODE_MODEM, &coid_modem, SC_MSG_DATA_UPLINK, v, NULL);
            if (err != last_up)
                sc_log("DATA_UPLINK -> %s", err ? strerror(err) : "OK");
            last_up = err;
        }
        sc_sleep_ms(1000);
    }
}
