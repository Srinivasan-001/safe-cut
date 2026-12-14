/* sc_revoke.c - manual revocation client for the response manager (M1).
 *
 *   sc_revoke add <src> <dst_node> <msg_type|ANY>
 *       src      : node name (e.g. sc_tcu_app) or type:<N> (secpol type id)
 *       dst_node : server node name (e.g. sc_brake_rm)
 *       msg_type : IMMOBILIZE, DATA_UPLINK, ... or ANY
 *   sc_revoke clear
 *   sc_revoke status
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "sc_common.h"

static int usage(void)
{
    fprintf(stderr, "usage: sc_revoke add <src> <dst_node> <msg|ANY> | clear | status\n");
    return 2;
}

int main(int argc, char **argv)
{
    int32_t v[4] = { 0, 0, 0, 0 };
    uint16_t type;
    sc_reply_t r;

    if (argc < 2)
        return usage();
    if (strcmp(argv[1], "add") == 0) {
        if (argc != 5)
            return usage();
        if (strncmp(argv[2], "type:", 5) == 0) {
            v[1] = atoi(argv[2] + 5);
        } else {
            sc_node_t src = sc_node_from_name(argv[2]);   /* revocations are node-keyed */
            if (src == SC_NODE_NONE) {
                fprintf(stderr, "sc_revoke: unknown node %s\n", argv[2]);
                return 1;
            }
            v[0] = (int32_t)src;
        }
        sc_node_t dst = sc_node_from_name(argv[3]);
        if (dst == SC_NODE_NONE) {
            fprintf(stderr, "sc_revoke: unknown node %s\n", argv[3]);
            return 1;
        }
        v[2] = (int32_t)dst;
        if (strcmp(argv[4], "ANY") != 0 && (v[3] = sc_msg_from_name(argv[4])) == 0) {
            fprintf(stderr, "sc_revoke: unknown message type %s\n", argv[4]);
            return 1;
        }
        type = SC_MSG_REVOKE_ADD;
    } else if (strcmp(argv[1], "clear") == 0) {
        type = SC_MSG_REVOKE_CLEAR;
    } else if (strcmp(argv[1], "status") == 0) {
        type = SC_MSG_RM_STATUS;
    } else {
        return usage();
    }

    sc_log_init(SC_NODE_OPERATOR);          /* the guard only accepts declared senders */
    int coid = sc_connect(SC_NODE_RESP, 2000);
    if (coid == -1) {
        fprintf(stderr, "sc_revoke: response manager not running\n");
        return 1;
    }
    int err = sc_send(coid, type, v, &r);
    if (err != 0) {
        fprintf(stderr, "sc_revoke: %s\n", strerror(err));
        return 1;
    }
    printf("ok: table version %d, %d entries\n", r.v[0], r.v[1]);
    return 0;
}
