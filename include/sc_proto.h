/*
 * sc_proto.h - SAFE-CUT node ids, message types and wire format.
 *
 * All SAFE-CUT messages use types above _IO_MAX (0x1FF) so they can never be
 * confused with resource-manager I/O messages that name_open() generates.
 */
#ifndef SC_PROTO_H
#define SC_PROTO_H

#include <stdint.h>

typedef enum {
    SC_NODE_NONE = 0,
    SC_NODE_SENSOR,     /* sc_sensor_sim   : wheel speed / radar / crash sensor (client) */
    SC_NODE_AEB,        /* sc_aeb          : automatic emergency braking + lane keep     */
    SC_NODE_BRAKE,      /* sc_brake_rm     : brake actuator server                       */
    SC_NODE_STEER,      /* sc_steer_rm     : steering actuator server                    */
    SC_NODE_MODEM,      /* sc_modem_rm     : shared cellular modem (eCall + telematics)  */
    SC_NODE_ECALL,      /* sc_ecall        : emergency call (UN R144)                    */
    SC_NODE_TCU,        /* sc_tcu_app      : telematics app (attack surface, client)     */
    SC_NODE_INFOTAIN,   /* sc_infotainment : infotainment (client)                       */
    SC_NODE_IDS,        /* sc_ids          : intrusion detection (reads guard telemetry) */
    SC_NODE_RESP,       /* sc_resp_mgr     : response manager, owns revocation table     */
    SC_NODE_BENCH,      /* sc_bench        : guard overhead benchmark server             */
    SC_NODE_OPERATOR,   /* sc_revoke       : human operator console (manual revocation)  */
    SC_NODE_COUNT
} sc_node_t;

typedef enum {
    SC_MSG_SENSOR_FRAME  = 0x1001, /* sensor -> aeb      v0=wheel cm/s v1=obstacle cm */
    SC_MSG_CRASH         = 0x1002, /* sensor -> ecall    v0=severity                  */
    SC_MSG_BRAKE_REQ     = 0x1003, /* aeb -> brake       v0=decel (m/s^2 * 100)       */
    SC_MSG_IMMOBILIZE    = 0x1004, /* tcu -> brake       v0=1 engage / 0 release      */
    SC_MSG_BRAKE_STATUS  = 0x1005, /* tcu -> brake       reply v0=decel v1=immobilized */
    SC_MSG_STEER_REQ     = 0x1006, /* aeb -> steer       v0=angle (deg * 100)         */
    SC_MSG_STEER_STATUS  = 0x1007, /* infotain -> steer  reply v0=angle               */
    SC_MSG_ECALL_TRIGGER = 0x1008, /* ecall -> modem     v0=lat v1=lon (deg * 1e6)    */
    SC_MSG_GNSS_GET      = 0x1009, /* ecall -> modem     reply v0=lat v1=lon          */
    SC_MSG_DATA_UPLINK   = 0x100A, /* tcu/infotain -> modem  v0=bytes                 */
    SC_MSG_MRM_ENGAGE    = 0x100B, /* resp -> brake/steer  minimal-risk maneuver      */

    SC_MSG_REVOKE_ADD    = 0x1100, /* tool -> resp       v0=pid v1=type v2=dst v3=msg */
    SC_MSG_REVOKE_CLEAR  = 0x1101, /* tool -> resp                                    */
    SC_MSG_RM_STATUS     = 0x1102, /* tool -> resp       reply v0=version v1=count    */
    SC_MSG_ALERT         = 0x1103, /* ids -> resp        sc_alert_t                   */

    SC_MSG_BENCH_ECHO    = 0x1200  /* bench client -> bench server                    */
} sc_msg_type_t;

typedef struct {
    uint16_t type;     /* sc_msg_type_t */
    uint16_t subtype;
    uint32_t seq;
    uint64_t ts_ns;    /* CLOCK_MONOTONIC at send time */
} sc_hdr_t;

typedef struct {
    sc_hdr_t hdr;
    int32_t  v[4];
} sc_msg_t;

typedef struct {
    int32_t status;    /* 0 = handled; otherwise an errno value */
    int32_t v[4];
} sc_reply_t;

/* Detection rules reported in an ALERT. */
typedef enum {
    SC_RULE_CONTEXT    = 1, /* R1: actuator command illegal in the vehicle state  */
    SC_RULE_UNDECLARED = 2, /* R2: sender not declared for this (server, type)    */
    SC_RULE_INDUCTION  = 3, /* R3: output rate exceeds the inducing input rate    */
    SC_RULE_REGISTRY   = 4  /* R4: registry slot rebound while old pid is alive   */
} sc_rule_t;

/* ids -> resp_mgr. Larger than sc_msg_t; servers receive into a buffer that
 * holds either. evidence_ns is when the guard saw the offending message. */
typedef struct {
    sc_hdr_t hdr;
    uint16_t rule;          /* sc_rule_t */
    uint16_t suspect_node;  /* sc_node_t; NONE if unattributed */
    int32_t  suspect_pid;
    uint16_t target_node;
    uint16_t msg_type;
    uint32_t count;
    uint64_t evidence_ns;
} sc_alert_t;

/* Name of the executable / process for a node, e.g. "sc_brake_rm". */
const char *sc_node_name(sc_node_t node);
/* Name passed to name_attach()/name_open(), e.g. "safecut_brake_rm". */
const char *sc_chan_name(sc_node_t node);
/* Short label for a message type, e.g. "IMMOBILIZE"; "?" if unknown. */
const char *sc_msg_name(uint16_t type);
/* Reverse lookups; return SC_NODE_NONE / 0 if not found. */
sc_node_t sc_node_from_name(const char *name);
uint16_t  sc_msg_from_name(const char *name);

#endif /* SC_PROTO_H */
