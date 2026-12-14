/* sc_proto.c - node and message name tables. */
#include <string.h>
#include "sc_proto.h"

static const char *const node_names[SC_NODE_COUNT] = {
    [SC_NODE_NONE]     = "none",
    [SC_NODE_SENSOR]   = "sc_sensor_sim",
    [SC_NODE_AEB]      = "sc_aeb",
    [SC_NODE_BRAKE]    = "sc_brake_rm",
    [SC_NODE_STEER]    = "sc_steer_rm",
    [SC_NODE_MODEM]    = "sc_modem_rm",
    [SC_NODE_ECALL]    = "sc_ecall",
    [SC_NODE_TCU]      = "sc_tcu_app",
    [SC_NODE_INFOTAIN] = "sc_infotainment",
    [SC_NODE_IDS]      = "sc_ids",
    [SC_NODE_RESP]     = "sc_resp_mgr",
    [SC_NODE_BENCH]    = "sc_bench",
    [SC_NODE_OPERATOR] = "sc_operator",
};

static const char *const chan_names[SC_NODE_COUNT] = {
    [SC_NODE_NONE]     = "",
    [SC_NODE_SENSOR]   = "safecut_sensor_sim",
    [SC_NODE_AEB]      = "safecut_aeb",
    [SC_NODE_BRAKE]    = "safecut_brake_rm",
    [SC_NODE_STEER]    = "safecut_steer_rm",
    [SC_NODE_MODEM]    = "safecut_modem_rm",
    [SC_NODE_ECALL]    = "safecut_ecall",
    [SC_NODE_TCU]      = "safecut_tcu_app",
    [SC_NODE_INFOTAIN] = "safecut_infotainment",
    [SC_NODE_IDS]      = "safecut_ids",
    [SC_NODE_RESP]     = "safecut_resp_mgr",
    [SC_NODE_BENCH]    = "safecut_bench",
    [SC_NODE_OPERATOR] = "safecut_operator",
};

static const struct { uint16_t type; const char *name; } msg_names[] = {
    { SC_MSG_SENSOR_FRAME,  "SENSOR_FRAME" },
    { SC_MSG_CRASH,         "CRASH" },
    { SC_MSG_BRAKE_REQ,     "BRAKE_REQ" },
    { SC_MSG_IMMOBILIZE,    "IMMOBILIZE" },
    { SC_MSG_BRAKE_STATUS,  "BRAKE_STATUS" },
    { SC_MSG_STEER_REQ,     "STEER_REQ" },
    { SC_MSG_STEER_STATUS,  "STEER_STATUS" },
    { SC_MSG_ECALL_TRIGGER, "ECALL_TRIGGER" },
    { SC_MSG_GNSS_GET,      "GNSS_GET" },
    { SC_MSG_DATA_UPLINK,   "DATA_UPLINK" },
    { SC_MSG_MRM_ENGAGE,    "MRM_ENGAGE" },
    { SC_MSG_REVOKE_ADD,    "REVOKE_ADD" },
    { SC_MSG_REVOKE_CLEAR,  "REVOKE_CLEAR" },
    { SC_MSG_RM_STATUS,     "RM_STATUS" },
    { SC_MSG_ALERT,         "ALERT" },
    { SC_MSG_BENCH_ECHO,    "BENCH_ECHO" },
};

const char *sc_node_name(sc_node_t node)
{
    return (node > SC_NODE_NONE && node < SC_NODE_COUNT) ? node_names[node] : "none";
}

const char *sc_chan_name(sc_node_t node)
{
    return (node > SC_NODE_NONE && node < SC_NODE_COUNT) ? chan_names[node] : "";
}

const char *sc_msg_name(uint16_t type)
{
    for (size_t i = 0; i < sizeof msg_names / sizeof msg_names[0]; i++)
        if (msg_names[i].type == type)
            return msg_names[i].name;
    return "?";
}

sc_node_t sc_node_from_name(const char *name)
{
    for (int n = SC_NODE_NONE + 1; n < SC_NODE_COUNT; n++)
        if (strcmp(node_names[n], name) == 0)
            return (sc_node_t)n;
    return SC_NODE_NONE;
}

uint16_t sc_msg_from_name(const char *name)
{
    for (size_t i = 0; i < sizeof msg_names / sizeof msg_names[0]; i++)
        if (strcmp(msg_names[i].name, name) == 0)
            return msg_names[i].type;
    return 0;
}
