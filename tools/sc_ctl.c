/*
 * sc_ctl - operator client for sc_launchd.
 *
 *   sc_ctl status
 *   sc_ctl start [-t a|e|E] [-A] [-m] [-X] [-K] [-S] [-c seconds]
 *   sc_ctl stop | reset-audit | attack
 *
 * start flags: -t a TCU attack, -t e TCU attack + escape, -A compromised AEB,
 * -m IDS monitor-only, -X response fault injection, -S modem stall,
 * -K test: every kill attempt fails, -t E test: helper leaves its session,
 * -c sensor crash time. Exit status 0 on success.
 */
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "sc_common.h"
#include "sc_launchd.h"

static int usage(void)
{
    fprintf(stderr, "usage: sc_ctl status | stop | reset-audit | attack |\n"
                    "       start [-t a|e|E] [-A] [-m] [-X] [-K] [-S] [-c seconds]\n");
    return 2;
}

int main(int argc, char **argv)
{
    if (argc < 2)
        return usage();
    sc_ld_msg_t m;
    memset(&m, 0, sizeof m);
    const char *cmd = argv[1];
    if (strcmp(cmd, "status") == 0) {
        m.type = SC_LD_STATUS;
    } else if (strcmp(cmd, "stop") == 0) {
        m.type = SC_LD_STOP;
    } else if (strcmp(cmd, "reset-audit") == 0) {
        m.type = SC_LD_RESET_AUDIT;
    } else if (strcmp(cmd, "attack") == 0) {
        m.type = SC_LD_ATTACK;
    } else if (strcmp(cmd, "start") == 0) {
        m.type = SC_LD_START;
        int opt;
        optind = 2;
        while ((opt = getopt(argc, argv, "t:AmXKSc:")) != -1) {
            switch (opt) {
            case 't':
                if (strcmp(optarg, "a") == 0)      m.flags |= SC_LDF_TCU_ATTACK;
                else if (strcmp(optarg, "e") == 0) m.flags |= SC_LDF_TCU_ESCAPE;
                else if (strcmp(optarg, "E") == 0) m.flags |= SC_LDF_TCU_ESCAPE | SC_LDF_TCU_DETACH;
                else return usage();
                break;
            case 'A': m.flags |= SC_LDF_AEB_ATTACK;  break;
            case 'm': m.flags |= SC_LDF_IDS_MONITOR; break;
            case 'X': m.flags |= SC_LDF_RESP_FAULT;  break;
            case 'K': m.flags |= SC_LDF_RESP_KILLFAIL; break;
            case 'S': m.flags |= SC_LDF_MODEM_STALL; break;
            case 'c': m.crash_after = atoi(optarg);  break;
            default:  return usage();
            }
        }
    } else {
        return usage();
    }

    sc_ld_reply_t r;
    int err = sc_ld_request(&m, &r);
    if (err != 0) {
        fprintf(stderr, "sc_ctl: %s unreachable: %s\n", SC_LAUNCHD_NAME, strerror(err));
        return 1;
    }
    if (r.status != 0) {
        fprintf(stderr, "sc_ctl %s: %s\n", cmd, strerror(r.status));
        return 1;
    }
    if (m.type == SC_LD_STATUS)
        printf("sc_launchd up (%s)\n", r.value ? "privileged: separate uids" : "UNPRIVILEGED test mode");
    else if (m.type == SC_LD_ATTACK)
        printf("attack probe finished, %d expectation(s) failed (see logs/sc_attack.log)\n", r.value);
    else if (m.type == SC_LD_START) {
        /* "ok" only once every node is registered and alive (a node that
         * failed to exec or died at start-up must not look like success). */
        int missing = 0;
        for (int tries = 0; tries < 50; tries++) {
            missing = 0;
            for (int n = SC_NODE_NONE + 1; n < SC_NODE_BENCH; n++) {
                pid_t p = sc_node_pid((sc_node_t)n);
                if (p <= 0 || (kill(p, 0) == -1 && errno == ESRCH))
                    missing++;
            }
            if (missing == 0)
                break;
            usleep(100000);
        }
        if (missing != 0) {
            for (int n = SC_NODE_NONE + 1; n < SC_NODE_BENCH; n++) {
                pid_t p = sc_node_pid((sc_node_t)n);
                if (p <= 0 || (kill(p, 0) == -1 && errno == ESRCH))
                    fprintf(stderr, "sc_ctl start: %s not running (see logs/)\n",
                            sc_node_name((sc_node_t)n));
            }
            return 1;
        }
        printf("sc_ctl start: ok, all %d nodes running\n", SC_NODE_BENCH - SC_NODE_NONE - 1);
    } else
        printf("sc_ctl %s: ok\n", cmd);
    return m.type == SC_LD_ATTACK && r.value != 0 ? 1 : 0;
}
