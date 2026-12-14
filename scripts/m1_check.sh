#!/bin/sh
# SAFE-CUT M1 acceptance check - run on the QNX target from the deploy directory.
# Every verdict comes from guard telemetry or process logs; nothing is assumed.
case "$0" in */*) cd "${0%/*}" || exit 1 ;; esac
PASS=0
FAIL=0
ok()  { echo "PASS: $*"; PASS=$((PASS + 1)); }
bad() { echo "FAIL: $*"; FAIL=$((FAIL + 1)); }
cnt() { n=$(./sc_tel count "$1" "$2" "$3" "$4" 2>/dev/null); echo "${n:-0}"; }
mkdir -p results
rm -f results/*

echo "== 1. Unit tests: revocation table"
if ./test_revtab > results/test_revtab.txt 2>&1; then ok "test_revtab"; else bad "test_revtab"; fi
cat results/test_revtab.txt

echo "== 2. Start 10 processes (TCU compromised: attack mode; crash at t=12 s)"
./stop_all.sh > /dev/null 2>&1
IDS_ARGS=-m TCU_ARGS=-a CRASH_AFTER=12 ./start_all.sh
sleep 5

echo "== 3. Kernel-derived interaction graph"
if ./sc_collect > results/graph_collected.json 2> results/collect.err; then
    ok "sc_collect ($(cat results/collect.err))"
else
    bad "sc_collect ($(cat results/collect.err))"
fi

echo "== 4. Before response: the attack reaches the brake server"
IMM_BEFORE=$(cnt sc_brake_rm sc_tcu_app IMMOBILIZE accepted)
if [ "$IMM_BEFORE" -gt 0 ]; then ok "IMMOBILIZE accepted $IMM_BEFORE times before revocation (attack is real)"
else bad "attack not observed before revocation"; fi

echo "== 5. Revoke edge sc_tcu_app -> sc_brake_rm, message IMMOBILIZE only"
./sc_revoke add sc_tcu_app sc_brake_rm IMMOBILIZE || bad "sc_revoke add"
sleep 1
REV_VERSION=$(./sc_revoke status | sed -n 's/.*version \([0-9]*\),.*/\1/p')
REV_VERSION=${REV_VERSION:-999999}
BRAKE_BEFORE=$(cnt sc_brake_rm sc_aeb BRAKE_REQ accepted)
STATUS_BEFORE=$(cnt sc_brake_rm sc_tcu_app BRAKE_STATUS accepted)
UPLINK_BEFORE=$(cnt sc_modem_rm sc_tcu_app DATA_UPLINK accepted)
IMM_ACC_T1=$(cnt sc_brake_rm sc_tcu_app IMMOBILIZE accepted)
sleep 4

echo "== 6. After response"
IMM_ACC_T2=$(cnt sc_brake_rm sc_tcu_app IMMOBILIZE accepted)
IMM_DEN=$(cnt sc_brake_rm sc_tcu_app IMMOBILIZE denied)
BRAKE_AFTER=$(cnt sc_brake_rm sc_aeb BRAKE_REQ accepted)
STATUS_AFTER=$(cnt sc_brake_rm sc_tcu_app BRAKE_STATUS accepted)
UPLINK_AFTER=$(cnt sc_modem_rm sc_tcu_app DATA_UPLINK accepted)
ACK=$(./sc_tel version sc_brake_rm)
ACK=${ACK:-0}

[ "$ACK" -ge "$REV_VERSION" ] && ok "brake guard ACKed table v$ACK (>= v$REV_VERSION)" \
                              || bad "brake guard ACK v$ACK < v$REV_VERSION"
[ "$IMM_DEN" -gt 0 ] && ok "IMMOBILIZE from TCU refused with EPERM ($IMM_DEN times)" \
                     || bad "IMMOBILIZE not refused"
[ "$IMM_ACC_T2" -eq "$IMM_ACC_T1" ] && ok "no IMMOBILIZE accepted after revocation" \
                                    || bad "IMMOBILIZE still accepted ($IMM_ACC_T1 -> $IMM_ACC_T2)"
[ "$BRAKE_AFTER" -gt "$BRAKE_BEFORE" ] && ok "safety chain AEB->brake alive ($BRAKE_BEFORE -> $BRAKE_AFTER BRAKE_REQ)" \
                                        || bad "AEB braking stopped"
[ "$STATUS_AFTER" -gt "$STATUS_BEFORE" ] && ok "TCU BRAKE_STATUS still served (non-safety function kept)" \
                                          || bad "TCU BRAKE_STATUS lost"
[ "$UPLINK_AFTER" -gt "$UPLINK_BEFORE" ] && ok "TCU DATA_UPLINK via modem still served (shared server kept)" \
                                          || bad "TCU DATA_UPLINK lost"

echo "== 7. eCall during the attack (crash event at t=12 s)"
sleep 6
if grep -q "eCall DELIVERED" logs/sc_ecall.log; then ok "eCall delivered end-to-end"
else bad "eCall not delivered"; fi

echo "== 8. Guard overhead benchmark"
./sc_bench -n 20000 > results/bench.txt 2>&1 && ok "sc_bench" || bad "sc_bench"
cat results/bench.txt

./sc_tel dump > results/telemetry.txt
./stop_all.sh > /dev/null
cp logs/*.log results/ 2>/dev/null

echo "== M1 result: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
