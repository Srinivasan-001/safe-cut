#!/bin/sh
# SAFE-CUT repeated measurements (answers "5 runs is not a statistic").
# Run on the target from the deploy directory, system stopped. Writes raw
# samples only; host/stats.py computes medians and bootstrap intervals.
#   results/stats_latency.txt  detect-to-contain latency, one value (ms) per run
#   results/stats_bench.txt    one line per sc_bench run: decision_ns dis_med en_med dis_p99 en_p99
#   results/stats_soak.txt     benign soak: seconds, alerts, response records
# N_LAT (default 30), N_BENCH (default 15), SOAK_S (default 300).
case "$0" in */*) cd "${0%/*}" || exit 1 ;; esac
N_LAT=${N_LAT:-30}; N_BENCH=${N_BENCH:-15}; SOAK_S=${SOAK_S:-300}
mkdir -p results
: > results/stats_latency.txt
: > results/stats_bench.txt

echo "== latency, $N_LAT runs of scenario A"
i=0
while [ $i -lt "$N_LAT" ]; do
    i=$((i + 1))
    TCU_ARGS=-a ./start_all.sh > /dev/null
    sleep 4
    L=$(sed -n 's/.*CONTAIN plan=[0-9]* latency_ms=\([0-9.]*\).*/\1/p' logs/sc_resp_mgr.log | head -1)
    echo "${L:-NA}" >> results/stats_latency.txt
    ./stop_all.sh > /dev/null 2>&1; sleep 1
done
echo "     $(grep -vc NA results/stats_latency.txt) of $N_LAT runs contained"

echo "== guard bench, $N_BENCH runs"
i=0
while [ $i -lt "$N_BENCH" ]; do
    i=$((i + 1))
    ./sc_bench -n 20000 > results/bench_run.txt 2>&1
    D=$(sed -n 's/.*guard decision only : mean \([0-9]*\) ns.*/\1/p' results/bench_run.txt)
    DM=$(sed -n 's/.*guard disabled *: median \([0-9]*\) ns, p99 \([0-9]*\) ns.*/\1 \2/p' results/bench_run.txt)
    EM=$(sed -n 's/.*guard enabled *: median \([0-9]*\) ns, p99 \([0-9]*\) ns.*/\1 \2/p' results/bench_run.txt)
    set -- $DM $EM
    echo "${D:-NA} ${1:-NA} ${3:-NA} ${2:-NA} ${4:-NA}" >> results/stats_bench.txt
done
rm -f results/bench_run.txt

echo "== benign soak, $SOAK_S s, no attack"
./start_all.sh > /dev/null
S1=$(./sc_tel count sc_aeb sc_sensor_sim SENSOR_FRAME accepted 2>/dev/null)
sleep "$SOAK_S"
S2=$(./sc_tel count sc_aeb sc_sensor_sim SENSOR_FRAME accepted 2>/dev/null)
NAL=$(grep -c "ALERT" logs/sc_ids.log)
NPL=$(grep -cE "PLAN|ENFORCE|ESCALATE|MRM" logs/sc_resp_mgr.log)
echo "$SOAK_S $NAL $NPL ${S1:-0} ${S2:-0}" > results/stats_soak.txt
./stop_all.sh > /dev/null 2>&1
echo "     $NAL alert(s), $NPL response record(s), SENSOR_FRAME ${S1:-0} -> ${S2:-0}"
echo "== done: results/stats_*.txt"
