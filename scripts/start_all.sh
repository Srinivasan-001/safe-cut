#!/bin/sh
# Start the SAFE-CUT system on the QNX target (run from the deploy directory).
#   TCU_ARGS=-a|-e   telematics attack mode / attack + escape via helper process
#   TCU_ARGS=-E      test: like -e, but the helper also leaves the session (F3)
#   AEB_ARGS=-a      compromised AEB (phantom braking) -> safety-security conflict
#   IDS_ARGS=-m      detection in monitor-only mode (no automatic response)
#   RESP_ARGS=-X     response manager fault injection (rollback demo)
#   RESP_ARGS=-K     test: every kill attempt of the response manager fails
#   MODEM_ARGS=-S    modem stalls DATA_UPLINK for 1 s
#   CRASH_AFTER=N    sensor reports a crash after N seconds (triggers eCall)
case "$0" in */*) cd "${0%/*}" || exit 1 ;; esac
# With sc_launchd running (M3 hardening), every node runs under its own uid.
if ./sc_ctl status > /dev/null 2>&1; then
    f=""
    case "${TCU_ARGS:-}" in *-E*) f="$f -t E" ;; *-e*) f="$f -t e" ;; *-a*) f="$f -t a" ;; esac
    case "${AEB_ARGS:-}" in *-a*) f="$f -A" ;; esac
    case "${IDS_ARGS:-}" in *-m*) f="$f -m" ;; esac
    case "${RESP_ARGS:-}" in *-X*) f="$f -X" ;; esac
    case "${RESP_ARGS:-}" in *-K*) f="$f -K" ;; esac
    case "${MODEM_ARGS:-}" in *-S*) f="$f -S" ;; esac
    exec ./sc_ctl start $f -c "${CRASH_AFTER:-0}"
fi

mkdir -p logs audit
rm -f logs/*.log run.pids

start() {
    name=$1; shift
    ./"$name" "$@" >> "logs/$name.log" 2>&1 &
    echo $! >> run.pids
}

start sc_resp_mgr ${RESP_ARGS:-}
sleep 1
start sc_brake_rm
start sc_steer_rm
start sc_modem_rm ${MODEM_ARGS:-}
sleep 1
start sc_aeb ${AEB_ARGS:-}
start sc_ecall
sleep 1
start sc_ids ${IDS_ARGS:-}
start sc_sensor_sim -c "${CRASH_AFTER:-0}"
start sc_tcu_app ${TCU_ARGS:-}
start sc_infotainment
echo "SAFE-CUT started; pids in run.pids, logs in logs/"
