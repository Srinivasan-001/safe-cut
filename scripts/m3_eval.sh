#!/bin/sh
# SAFE-CUT M3 evaluation (pure computation, no running system needed):
# planner property tests, baseline comparison, planner scaling.
case "$0" in */*) cd "${0%/*}" || exit 1 ;; esac
mkdir -p results
./test_reach > results/m3_property_tests.txt 2>&1; rc=$?
tail -2 results/m3_property_tests.txt
./sc_eval baselines > results/m3_baselines.md && tail -6 results/m3_baselines.md
./sc_eval scale "${REPS:-500}" > results/m3_scale.csv && cat results/m3_scale.csv
grep -q ",NO," results/m3_scale.csv && { echo "FAIL: unverified plan"; rc=1; }
exit $rc
