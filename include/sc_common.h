/* sc_common.h - shared helpers for SAFE-CUT processes. */
#ifndef SC_COMMON_H
#define SC_COMMON_H

#include <stdint.h>
#include <sys/types.h>
#include "sc_proto.h"
#include "sc_vstate.h"

#define SC_REGISTRY_SHM "/safecut_registry"
#define SC_REVTAB_SHM   "/safecut_revtab"
#define SC_TEL_SHM_FMT  "/safecut_tel_%s"   /* %s = node name */

/* Default bound on how long a client may stay SEND/REPLY-blocked. Safety
 * clients must never block indefinitely on a server that might be
 * compromised or revoked. */
#define SC_SEND_TIMEOUT_NS  (50ull * 1000ull * 1000ull)

uint64_t sc_now_ns(void);
void     sc_sleep_ms(unsigned ms);

/* printf-style logging prefixed with a monotonic timestamp and node name. */
void sc_log_init(sc_node_t self);
void sc_log(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

/* Connect to a SAFE-CUT server, retrying for up to retry_ms. Returns coid or -1. */
int sc_connect(sc_node_t server, unsigned retry_ms);

/* Send one message with a bounded block time. Returns 0 on success, otherwise
 * a positive errno (EPERM when revoked, ETIMEDOUT when the server is stuck). */
int sc_send(int coid, uint16_t type, const int32_t v[4], sc_reply_t *reply_out);
/* sc_send to a named server through a cached connection (*coid, -1 = none).
 * Connects lazily and drops the connection when the server has gone away, so
 * a restarted server is picked up again. Returns ENOTCONN if unreachable. */
int sc_send_to(sc_node_t server, int *coid, uint16_t type, const int32_t v[4],
               sc_reply_t *reply_out);

/* Find the pid of a running process by executable base name; -1 if none. */
pid_t sc_find_pid(const char *exe_name);
/* pid registered by a running node (see process registry), or -1. */
pid_t sc_node_pid(sc_node_t node);
/* Node a pid is registered as (no liveness check; guard hot path), or NONE. */
sc_node_t sc_pid_node(int32_t pid);
/* Send an arbitrary SAFE-CUT message (e.g. sc_alert_t) with the usual timeout. */
int sc_send_raw(int coid, const void *msg, size_t len, sc_reply_t *reply_out);
/* Copy the executable base name of pid into buf; returns 0 on success. */
int   sc_pid_name(pid_t pid, char *buf, size_t len);

#endif /* SC_COMMON_H */
