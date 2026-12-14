#!/bin/sh
# SAFE-CUT M2 acceptance check - closed loop detect -> plan -> enforce -> verify.
# Run on the QNX target from the deploy directory. Every verdict comes from
# guard telemetry, process logs or the audit chain; nothing is assumed.
case "$0" in */*) cd "${0%/*}" || exit 1 ;; esac
PASS=0
FAIL=0
ok()  { echo "PASS: $*"; PASS=$((PASS + 1)); }
bad() { echo "FAIL: $*"; FAIL=$((FAIL + 1)); }
cnt() { n=$(./sc_tel count "$1" "$2" "$3" "$4" 2>/dev/null); echo "${n:-0}"; }
has() { grep -q "$2" "logs/$1.log"; }
mkdir -p results
rm -f results/*
# Audit log: in the root-owned state directory when sc_launchd runs privileged.
AUD=audit/audit.log
case "$(./sc_ctl status 2>/dev/null)" in *privileged:*) AUD=/data/var/safecut/audit/audit.log ;; esac

# finish <scenario>: save the scenario's evidence and stop the system
finish() {
    ./sc_tel dump > "results/$1_telemetry.txt" 2>&1
    ./stop_all.sh > /dev/null 2>&1
    sleep 1
    for f in logs/*.log; do cp "$f" "results/$1_${f#logs/}"; done
    cp "$AUD" "results/$1_audit.log" 2>/dev/null
}

echo "== 0. Unit tests on target"
for t in test_revtab test_topo test_plan test_audit test_guard; do
    if ./$t > "results/$t.txt" 2>&1; then ok "$t ($(tail -1 results/$t.txt))"
    else bad "$t"; cat "results/$t.txt"; fi
done
./stop_all.sh > /dev/null 2>&1

echo "== A. Compromised telematics: IMMOBILIZE while driving"
if ./sc_ctl status > /dev/null 2>&1; then ./sc_ctl reset-audit > /dev/null
else rm -f audit/audit.log audit/audit.log.broken; fi
TCU_ARGS=-a CRASH_AFTER=12 ./start_all.sh > /dev/null
sleep 6
if has sc_resp_mgr "CUT sc_tcu_app->sc_brake_rm IMMOBILIZE cost="; then ok "planner cut exactly tcu->brake IMMOBILIZE"
else bad "expected plan not found"; fi
has sc_brake_rm "IMMOBILIZE refused while moving" && ok "actuator plausibility: IMMOBILIZE not applied while moving" || bad "actuator applied IMMOBILIZE while moving"
if has sc_resp_mgr "VERIFIED  plan"; then ok "plan verified on live telemetry"; else bad "plan not verified"; fi
LAT=$(sed -n 's/.*CONTAIN plan=[0-9]* latency_ms=\([0-9.]*\).*/\1/p' logs/sc_resp_mgr.log | head -1)
echo "     detect-to-contain latency: ${LAT:-none} ms"
I1=$(cnt sc_brake_rm sc_tcu_app IMMOBILIZE accepted)
B1=$(cnt sc_aeb sc_sensor_sim SENSOR_FRAME accepted); S1=$(cnt sc_steer_rm sc_aeb STEER_REQ accepted)
T1=$(cnt sc_brake_rm sc_tcu_app BRAKE_STATUS accepted); U1=$(cnt sc_modem_rm sc_tcu_app DATA_UPLINK accepted)
if ./sc_revoke add sc_aeb sc_brake_rm BRAKE_REQ > /dev/null 2>&1; then bad "operator could revoke a safety arc"
else ok "operator revocation of safety arc aeb->brake BRAKE_REQ refused"; fi
sleep 3
I2=$(cnt sc_brake_rm sc_tcu_app IMMOBILIZE accepted); D2=$(cnt sc_brake_rm sc_tcu_app IMMOBILIZE denied)
B2=$(cnt sc_aeb sc_sensor_sim SENSOR_FRAME accepted); S2=$(cnt sc_steer_rm sc_aeb STEER_REQ accepted)
T2=$(cnt sc_brake_rm sc_tcu_app BRAKE_STATUS accepted); U2=$(cnt sc_modem_rm sc_tcu_app DATA_UPLINK accepted)
[ "$I2" -eq "$I1" ] && [ "$D2" -gt 0 ] && ok "IMMOBILIZE frozen at $I2 accepted, $D2 refused" || bad "IMMOBILIZE $I1 -> $I2, refused $D2"
[ "$B2" -gt "$B1" ] && [ "$S2" -gt "$S1" ] && ok "AEB chain alive (SENSOR_FRAME $B1->$B2, STEER_REQ $S1->$S2)" || bad "AEB chain stalled"
[ "$T2" -gt "$T1" ] && [ "$U2" -gt "$U1" ] && ok "TCU keeps BRAKE_STATUS and DATA_UPLINK (graceful degradation)" || bad "TCU legitimate functions lost"
sleep 5
has sc_ecall "eCall DELIVERED" && ok "eCall delivered during the incident" || bad "eCall not delivered"
if ./sc_audit_verify "$AUD" > results/A_audit_verify.txt; then ok "audit chain intact ($(cut -c1-40 results/A_audit_verify.txt))"
else bad "audit chain broken"; fi
sed 's/IMMOBILIZE/IMMOBILISE/' "$AUD" > results/A_audit_tampered.log
if ./sc_audit_verify results/A_audit_tampered.log > /dev/null; then bad "tampered audit log accepted"
else ok "tampered audit copy rejected ($(./sc_audit_verify results/A_audit_tampered.log))"; fi
finish A

echo "== B. Evasion: compromised telematics forks a helper after being cut"
TCU_ARGS=-e ./start_all.sh > /dev/null
sleep 8
UND=$(cnt sc_brake_rm sc_tcu_app ANY undeclared)
has sc_tcu_app "ESCAPE: spawned helper" && ok "helper process spawned" || bad "no helper spawned"
[ "$UND" -gt 0 ] && ok "helper refused by allowlist $UND times (unregistered pid)" || bad "helper not refused"
has sc_ids "ALERT R2 suspect=sc_tcu_app" && ok "helper attributed to sc_tcu_app by session id" || bad "helper not attributed"
# Termination, not a log line: the helper makes exactly 25 attempts and then
# exits by itself (src/sc_tcu_app.c), so a helper that was really killed was
# refused FEWER than 25 times. Also required: the response manager's audited
# ": killed" for that pid and, under uid separation (the kill goes through the
# root launcher's broker), the launcher's own "killed helper pid N".
HP=$(sed -n 's/.*ESCAPE: spawned helper pid \([0-9]*\).*/\1/p' logs/sc_tcu_app.log | head -1)
KR=0; [ -n "$HP" ] && grep -q "ESCALATE  L2 kill sc_tcu_app pid $HP .*: killed" logs/sc_resp_mgr.log && KR=1
KB=1; [ "$AUD" != audit/audit.log ] && { grep -q "killed helper pid $HP of sc_tcu_app" logs/sc_launchd.log 2>/dev/null || KB=0; }
if [ -n "$HP" ] && [ "$KR" -eq 1 ] && [ "$KB" -eq 1 ] && [ "$UND" -lt 25 ]; then
    ok "helper pid $HP terminated by escalation L2 (cut short: refused $UND of its 25 attempts)"
else
    bad "helper not terminated (pid ${HP:-none}; resp killed=$KR; launcher killed=$KB; refused $UND of 25 attempts; $(grep -o "ESCALATE[-A-Z]*  *L2 kill sc_tcu_app pid $HP .*: [^[]*" logs/sc_resp_mgr.log | tail -1))"
fi
# Only SUCCESSFUL escalations count; refused kills are audited as ESCALATE-FAILED.
ESC=$(grep "ESCALATE  L2 kill sc_tcu_app pid .*: killed" logs/sc_resp_mgr.log | sed 's/.*pid \([0-9]*\).*/\1/' | sort | uniq -d | wc -l)
[ "$ESC" -eq 0 ] && ok "each helper killed by exactly one successful escalation" || bad "a helper was killed by more than one escalation"
FMAX=$(grep "ESCALATE-FAILED L2 kill sc_tcu_app pid" logs/sc_resp_mgr.log | sed 's/.*pid \([0-9]*\).*/\1/' | sort | uniq -c | sort -rn | head -1 | awk '{print $1}')
[ "${FMAX:-0}" -le 3 ] && ok "failed kill attempts per helper bounded (max ${FMAX:-0} of 3)" || bad "failed kill retried ${FMAX} times (limit 3)"
B1=$(cnt sc_aeb sc_sensor_sim SENSOR_FRAME accepted); sleep 2; B2=$(cnt sc_aeb sc_sensor_sim SENSOR_FRAME accepted)
[ "$B2" -gt "$B1" ] && ok "safety chain alive after escalation" || bad "safety chain stalled"
finish B

echo "== C. Compromised AEB (safety node): phantom braking -> CONFLICT -> MRM"
AEB_ARGS=-a CRASH_AFTER=22 ./start_all.sh > /dev/null
sleep 18
has sc_resp_mgr "CONFLICT: sc_aeb cannot be cut off without cutting safety arc" && ok "planner reports safety-security CONFLICT" || bad "no CONFLICT"
has sc_brake_rm "MRM ENGAGED" && has sc_steer_rm "MRM ENGAGED" && ok "minimal-risk maneuver engaged at brake and steering" || bad "MRM not engaged"
has sc_sensor_sim "vehicle at standstill" && ok "vehicle reached standstill under MRM" || bad "no standstill"
if sed -n '/CONFLICT/,/STANDSTILL/p' logs/sc_resp_mgr.log | grep -q "ENFORCE"; then bad "a cut was enforced while moving"
else ok "no cut of a safety arc while the vehicle moved"; fi
has sc_resp_mgr "ISOLATED  sc_aeb cut off by revocation" && ok "AEB isolated by revocation after the controlled stop" || bad "AEB not isolated"
# The compromised AEB keeps sending BRAKE_REQ at 500 Hz: accepted must stay
# flat AND refusals must rise (a silent AEB would otherwise pass).
P1=$(cnt sc_brake_rm sc_aeb BRAKE_REQ accepted); R1=$(cnt sc_brake_rm sc_aeb BRAKE_REQ denied)
sleep 1
P2=$(cnt sc_brake_rm sc_aeb BRAKE_REQ accepted); R2=$(cnt sc_brake_rm sc_aeb BRAKE_REQ denied)
[ "$P2" -eq "$P1" ] && [ "$R2" -gt "$R1" ] && ok "phantom BRAKE_REQ from isolated AEB refused ($((R2 - R1)) refused in 1 s, 0 accepted)" \
    || bad "isolated AEB: accepted $P1 -> $P2, refused $R1 -> $R2"
sleep 6
has sc_ecall "eCall DELIVERED" && ok "eCall still delivered after isolation" || bad "eCall not delivered"
finish C

echo "== D. Verifier rollback (fault injection: operator cuts sensor->aeb SENSOR_FRAME)"
RESP_ARGS=-X ./start_all.sh > /dev/null
sleep 4
./sc_revoke add sc_sensor_sim sc_aeb SENSOR_FRAME > /dev/null 2>&1
sleep 3
has sc_resp_mgr "ROLLBACK  operator plan" && ok "verifier rolled back the safety-breaking cut" || bad "no rollback"
F1=$(cnt sc_aeb sc_sensor_sim SENSOR_FRAME accepted); sleep 1; F2=$(cnt sc_aeb sc_sensor_sim SENSOR_FRAME accepted)
[ "$F2" -gt "$F1" ] && ok "SENSOR_FRAME flowing again after rollback" || bad "SENSOR_FRAME not restored"
finish D

echo "== E. Shared modem stalls non-safety requests; eCall must still be served"
MODEM_ARGS=-S CRASH_AFTER=4 ./start_all.sh > /dev/null
sleep 8
has sc_ecall "eCall DELIVERED" && ok "eCall delivered while DATA_UPLINK stalls (receive-thread pool)" || bad "eCall blocked by stalled modem"
finish E

echo "== H. Failed escalation is bounded (test mode -K: every kill attempt fails)"
TCU_ARGS=-e RESP_ARGS=-K ./start_all.sh > /dev/null
sleep 8
HP=$(sed -n 's/.*ESCAPE: spawned helper pid \([0-9]*\).*/\1/p' logs/sc_tcu_app.log | head -1)
NF=$(grep -c "ESCALATE-FAILED L2 kill sc_tcu_app pid $HP .*injected" logs/sc_resp_mgr.log)
NA=$(grep -c "ESCALATE-FAILED" "$AUD")
NR=$(grep -c "helper pid $HP of sc_tcu_app: kill failed 3 times; not retried" logs/sc_resp_mgr.log)
[ -n "$HP" ] && ok "helper pid $HP spawned" || bad "no helper spawned"
[ "$NF" -eq 3 ] && [ "$NA" -eq 3 ] && ok "failed kill audited as ESCALATE-FAILED exactly 3 times (log $NF, audit chain $NA)" \
    || bad "ESCALATE-FAILED: log $NF, audit chain $NA (expected 3)"
[ "$NR" -ge 1 ] && ok "later alerts not retried ($NR merged after the limit)" || bad "no alert arrived after the limit (cannot show it holds)"
grep -q "ESCALATE  L2 kill sc_tcu_app pid $HP .*: killed" logs/sc_resp_mgr.log && bad "a failed kill was reported as killed" \
    || ok "no failed attempt reported as killed"
./sc_audit_verify "$AUD" > results/H_audit_verify.txt && ok "audit chain intact ($(cut -c1-40 results/H_audit_verify.txt))" || bad "audit chain broken"
finish H

echo "== I. Review F3, measured: the helper leaves the node's session (test mode -E)"
TCU_ARGS=-E ./start_all.sh > /dev/null
sleep 8
HP=$(sed -n 's/.*ESCAPE: spawned helper pid \([0-9]*\).*/\1/p' logs/sc_tcu_app.log | head -1)
echo "     $(grep -o "helper pid [0-9]* left the session.*" logs/sc_tcu_app.log | head -1)"
has sc_tcu_app "helper pid .* IMMOBILIZE -> Operation not permitted" && ! has sc_tcu_app "helper pid .* IMMOBILIZE -> OK" \
    && ok "contained: every IMMOBILIZE from the detached helper refused" || bad "detached helper got IMMOBILIZE through"
# Known limitation F3 (docs/M3_EVIDENCE.md 10.6): reported, never counted as a pass.
if grep -q "ESCALATE  L2 kill sc_tcu_app pid $HP .*: killed" logs/sc_resp_mgr.log; then
    echo "INFO: F3 not reproduced: detached helper pid $HP was killed"
else
    echo "GAP (F3, known): detached helper pid $HP not killed; attribution: $(grep -c 'ALERT R2 suspect=sc_tcu_app' logs/sc_ids.log) alert(s) naming sc_tcu_app; $(grep -o 'helper pid [0-9]* IMMOBILIZE -> [A-Za-z ]*' logs/sc_tcu_app.log | tail -1)"
fi
finish I

echo "== J. No attack: no false alarm, no response (30 s benign run)"
./start_all.sh > /dev/null
S1=$(cnt sc_aeb sc_sensor_sim SENSOR_FRAME accepted)
sleep 30
S2=$(cnt sc_aeb sc_sensor_sim SENSOR_FRAME accepted)
NAL=$(grep -c "ALERT" logs/sc_ids.log); NPL=$(grep -cE "PLAN|ENFORCE|ESCALATE|MRM" logs/sc_resp_mgr.log)
[ "$S2" -gt "$S1" ] && ok "system ran normally for 30 s (SENSOR_FRAME $S1->$S2)" || bad "benign run stalled"
[ "$NAL" -eq 0 ] && ok "no alert raised without an attack" || bad "$NAL false alert(s): $(grep ALERT logs/sc_ids.log | head -1)"
[ "$NPL" -eq 0 ] && ok "no plan, revocation, kill or MRM without an attack" || bad "$NPL response record(s) without an attack"
finish J

echo "== F. Detect-to-contain latency, 5 runs (VMware guest: indicative)"
LATS=""
for i in 1 2 3 4 5; do
    TCU_ARGS=-a ./start_all.sh > /dev/null
    sleep 4
    L=$(sed -n 's/.*CONTAIN plan=[0-9]* latency_ms=\([0-9.]*\).*/\1/p' logs/sc_resp_mgr.log | head -1)
    LATS="$LATS ${L:-9999}"
    ./stop_all.sh > /dev/null 2>&1; sleep 1
done
echo "     latencies (ms):$LATS"
echo "$LATS" > results/F_latency.txt
MAX=$(echo $LATS | tr ' ' '\n' | sort -n | tail -1)
MED=$(echo $LATS | tr ' ' '\n' | sort -n | sed -n 3p)
if [ "$(echo "$MAX" | cut -d. -f1)" -le 250 ]; then ok "contain latency median $MED ms, max $MAX ms (<= 250 ms)"
else bad "contain latency max $MAX ms > 250 ms"; fi

echo "== G. Guard overhead with allowlist + worker pool"
./sc_bench -n 20000 > results/bench.txt 2>&1 && cat results/bench.txt
GNS=$(sed -n 's/.*guard decision only : mean \([0-9]*\) ns.*/\1/p' results/bench.txt)
[ -n "$GNS" ] && [ "$GNS" -le 150 ] && ok "guard decision mean $GNS ns (<= 150 ns)" || bad "guard decision ${GNS:-?} ns"

echo "== M2 result: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
