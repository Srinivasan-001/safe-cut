#!/bin/sh
# SAFE-CUT M3 check: separate-uid hardening under sc_launchd.
#   U. attack probe under the telematics uid: every privileged action refused
#   M2 regression: all M2 scenarios with every node under its own uid
#   E. evaluation: property tests, baselines, planner scaling
# SKIP_PROBE=1 skips the probe (use it on a policy-LEARNING image, where the
# probe's attempts would be learned as legitimate and could really succeed).
case "$0" in */*) cd "${0%/*}" || exit 1 ;; esac
PASS=0; FAIL=0
ok()  { echo "PASS: $*"; PASS=$((PASS + 1)); }
bad() { echo "FAIL: $*"; FAIL=$((FAIL + 1)); }

S=$(./sc_ctl status 2>&1) || { echo "sc_launchd is not running: start it once as root (see README)"; exit 1; }
echo "== $S"
case "$S" in *privileged:*) PRIV=1 ;; *) PRIV=0 ;; esac

echo "== U. Attack probe under the TCU's uid (system running)"
./sc_ctl start -t a -c 0 > /dev/null
sleep 3
if [ $PRIV -eq 1 ] && [ "${SKIP_PROBE:-0}" = 1 ]; then
    echo "     (SKIP_PROBE=1: probe skipped)"
elif [ $PRIV -eq 1 ]; then
    ./sc_ctl attack > /dev/null 2>&1
    grep -E "^(PASS|FAIL|GAP)|security policy" logs/sc_attack.log
    NF=$(grep -c "^FAIL" logs/sc_attack.log); NP=$(grep -c "^PASS" logs/sc_attack.log)
    # Exact count, not a minimum: a probe that died half-way must not pass.
    # 22 actions without a policy; with secpol the 2 message actions to the
    # response manager become 4 refused connects (24).
    if grep -q "security policy in force" logs/sc_attack.log; then NX=24; else NX=22; fi
    [ "$NF" -eq 0 ] && [ "$NP" -eq "$NX" ] && grep -q "attack probe: 0 attempt(s) succeeded" logs/sc_attack.log \
        && ok "attack probe: $NP privileged actions refused, 0 succeeded (all $NX expected actions ran)" \
        || bad "attack probe: $NF succeeded, $NP of $NX refused, summary: $(grep 'attack probe:' logs/sc_attack.log)"
    if grep -q "security policy in force" logs/sc_attack.log; then
        NK=$(grep -c "^PASS: connect to .*(no declared arc) refused" logs/sc_attack.log)
        [ "$NK" -eq 4 ] && ok "kernel refused all 4 connections outside the declared topology (secpol)" \
            || bad "secpol: only $NK of 4 undeclared connections refused"
    else
        echo "     known gap without secpol: $(grep -c '^GAP' logs/sc_attack.log) undeclared connection(s) possible"
    fi
    NU=$(grep "started sc_" logs/sc_launchd.log | tail -10 | sed -n 's/.* uid \(20[0-9][0-9]\)$/\1/p' | sort -u | wc -l)
    [ "$NU" -eq 10 ] && ok "10 nodes started under 10 distinct uids" || bad "uids not separated"
else
    echo "     (unprivileged test mode: probe skipped)"
fi
./sc_ctl stop > /dev/null
cp logs/sc_attack.log logs/sc_launchd.log . 2>/dev/null   # saved to results/ at the end

echo "== M2 regression under sc_launchd"
./m2_check.sh > m3_m2_regression.txt 2>&1      # m2_check clears results/
mv m3_m2_regression.txt results/
tail -1 results/m3_m2_regression.txt
grep "^FAIL" results/m3_m2_regression.txt
# Exact count: "0 passed, 0 failed" (a script that stopped early) must not pass.
M2_EXPECTED=43
grep -q "M2 result: $M2_EXPECTED passed, 0 failed" results/m3_m2_regression.txt \
    && ok "M2 scenarios pass under sc_launchd ($([ $PRIV -eq 1 ] && echo 'every node under its own uid' || echo 'UNPRIVILEGED test mode: single uid'))" \
    || bad "M2 regression under sc_launchd"

echo "== E. Evaluation"
./m3_eval.sh > results/m3_eval.txt 2>&1 && ok "property tests, baselines, scaling (results/m3_*)" || bad "evaluation"

mv sc_attack.log sc_launchd.log results/ 2>/dev/null
echo "== M3 result: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
