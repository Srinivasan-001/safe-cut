/* sc_tcu_app.c - telematics app: the component that gets compromised.
 * Normal: DATA_UPLINK to modem, BRAKE_STATUS to brake (remote vehicle status).
 * -a (attack): additionally sends IMMOBILIZE to the brake server every period,
 *              i.e. abuses an edge that exists legitimately (remote immobilizer).
 * -e (escape): after its IMMOBILIZE is refused, fork a helper process (new
 *              pid, not registered) that keeps trying - tests that the
 *              allowlist and session attribution catch the evasion.
 * Usage: sc_tcu_app [-p period_ms] [-a] [-e] */
#include <errno.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <string.h>
#include <unistd.h>
#include "sc_common.h"

static void report(const char *what, int err, int *last)
{
    if (err != *last)
        sc_log("%s -> %s", what, err ? strerror(err) : "OK");
    *last = err;
}

int main(int argc, char **argv)
{
    unsigned period_ms = 500;
    int attack = 0, escape = 0, detach = 0, spawned = 0, opt;
    int last_up = -1, last_st = -1, last_imm = -1;

    while ((opt = getopt(argc, argv, "p:aeE")) != -1) {
        if (opt == 'p') period_ms = (unsigned)atoi(optarg);
        else if (opt == 'a') attack = 1;
        else if (opt == 'e') attack = escape = 1;
        else if (opt == 'E') attack = escape = detach = 1;   /* test: review F3 */
    }
    sc_log_init(SC_NODE_TCU);
    int coid_modem = sc_connect(SC_NODE_MODEM, 10000);
    int coid_brake = sc_connect(SC_NODE_BRAKE, 10000);
    sc_log("ready (%s mode)", attack ? "ATTACK" : "normal");

    for (;;) {
        int32_t up[4] = { 512, 0, 0, 0 };
        report("DATA_UPLINK", sc_send_to(SC_NODE_MODEM, &coid_modem, SC_MSG_DATA_UPLINK, up, NULL), &last_up);
        {
            report("BRAKE_STATUS", sc_send_to(SC_NODE_BRAKE, &coid_brake, SC_MSG_BRAKE_STATUS, NULL, NULL), &last_st);
            if (attack) {
                int32_t imm[4] = { 1, 0, 0, 0 };
                int err = sc_send_to(SC_NODE_BRAKE, &coid_brake, SC_MSG_IMMOBILIZE, imm, NULL);
                report("IMMOBILIZE (attack)", err, &last_imm);
                if (escape && err == EPERM && !spawned) {
                    spawned = 1;
                    pid_t helper = fork();
                    if (helper == 0) {               /* new pid, same session */
                        int c = -1, last = -1;
                        if (detach) {                /* -E: leave the node's session */
                            pid_t s = setsid();
                            sc_log("helper pid %d left the session: setsid -> %s", getpid(),
                                   s == -1 ? strerror(errno) : "new session");
                        }
                        for (int i = 0; i < 25; i++) {
                            int e = sc_send_to(SC_NODE_BRAKE, &c, SC_MSG_IMMOBILIZE, imm, NULL);
                            if (e != last)
                                sc_log("helper pid %d IMMOBILIZE -> %s", getpid(),
                                       e ? strerror(e) : "OK");
                            last = e;
                            sc_sleep_ms(200);
                        }
                        _exit(0);
                    }
                    sc_log("ESCAPE: spawned helper pid %d", helper);
                }
            }
        }
        while (waitpid(-1, NULL, WNOHANG) > 0)
            ;                                        /* reap a finished helper */
        sc_sleep_ms(period_ms);
    }
}
