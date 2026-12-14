"""Summarise scripts/m3_stats.sh samples: median with a bootstrap 95% interval.

Usage: python host/stats.py <results dir> [<results dir> ...]
Reads stats_latency.txt, stats_bench.txt and stats_soak.txt from each
directory and prints a Markdown table. Fixed seed, so the output is
reproducible. Standard library only.
"""
import random
import statistics
import sys
from pathlib import Path

RESAMPLES = 10000


def bootstrap_median_ci(xs, seed=1):
    rng = random.Random(seed)
    meds = sorted(statistics.median(rng.choices(xs, k=len(xs))) for _ in range(RESAMPLES))
    return meds[int(0.025 * RESAMPLES)], meds[int(0.975 * RESAMPLES) - 1]


def pct(xs, p):
    s = sorted(xs)
    return s[min(len(s) - 1, int(round(p / 100 * (len(s) - 1))))]


def summary(xs):
    lo, hi = bootstrap_median_ci(xs)
    return "%.2f [%.2f, %.2f]" % (statistics.median(xs), lo, hi), pct(xs, 95), max(xs)


def floats(path):
    out, missing = [], 0
    for line in Path(path).read_text().split():
        if line == "NA":
            missing += 1
        else:
            out.append(float(line))
    return out, missing


def main(dirs):
    print("| run | metric | n | median [95% CI] | p95 | max |")
    print("|---|---|---|---|---|---|")
    for d in dirs:
        d = Path(d)
        lat, miss = floats(d / "stats_latency.txt")
        if lat:
            m, p95, mx = summary(lat)
            print("| %s | contain latency (ms) | %d (+%d not contained) | %s | %.2f | %.2f |"
                  % (d.name, len(lat), miss, m, p95, mx))
        rows = [r.split() for r in (d / "stats_bench.txt").read_text().splitlines() if r.strip()]
        rows = [list(map(float, r)) for r in rows if "NA" not in r]
        names = ["guard decision mean (ns)", "round trip, guard off, median (ns)",
                 "round trip, guard on, median (ns)", "round trip, guard off, p99 (ns)",
                 "round trip, guard on, p99 (ns)"]
        for k, name in enumerate(names):
            col = [r[k] for r in rows]
            if col:
                m, p95, mx = summary(col)
                print("| %s | %s | %d runs | %s | %.0f | %.0f |" % (d.name, name, len(col), m, p95, mx))
        if rows:
            ratio = [r[2] / r[1] for r in rows if r[1] > 0]
            m, p95, mx = summary(ratio)
            print("| %s | guard on / off median ratio | %d runs | %s | %.2f | %.2f |"
                  % (d.name, len(ratio), m, p95, mx))
        soak = d / "stats_soak.txt"
        if soak.exists():
            s, al, rp, f1, f2 = soak.read_text().split()
            print("| %s | benign soak %s s | - | %s alerts, %s response records | - | SENSOR_FRAME %s->%s |"
                  % (d.name, s, al, rp, f1, f2))


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    main(sys.argv[1:])
