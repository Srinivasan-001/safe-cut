| run | metric | n | median [95% CI] | p95 | max |
|---|---|---|---|---|---|
| stats_stage1 | contain latency (ms) | 30 (+0 not contained) | 26.48 [25.50, 27.25] | 29.62 | 35.79 |
| stats_stage1 | guard decision mean (ns) | 15 runs | 41.00 [38.00, 47.00] | 54 | 93 |
| stats_stage1 | round trip, guard off, median (ns) | 15 runs | 2239.00 [2144.00, 2260.00] | 2266 | 2268 |
| stats_stage1 | round trip, guard on, median (ns) | 15 runs | 2262.00 [2244.00, 2276.00] | 2288 | 2290 |
| stats_stage1 | round trip, guard off, p99 (ns) | 15 runs | 23797.00 [23415.00, 25058.00] | 27726 | 43003 |
| stats_stage1 | round trip, guard on, p99 (ns) | 15 runs | 23401.00 [23346.00, 23774.00] | 26208 | 27101 |
| stats_stage1 | guard on / off median ratio | 15 runs | 1.01 [1.00, 1.02] | 1.11 | 1.12 |
| stats_stage1 | benign soak 300 s | - | 0 alerts, 0 response records | - | SENSOR_FRAME 1->14006 |
| stats_secpol | contain latency (ms) | 30 (+0 not contained) | 25.18 [24.72, 26.01] | 29.78 | 30.47 |
| stats_secpol | guard decision mean (ns) | 15 runs | 42.00 [39.00, 47.00] | 60 | 60 |
| stats_secpol | round trip, guard off, median (ns) | 15 runs | 2232.00 [2187.00, 2253.00] | 2260 | 2270 |
| stats_secpol | round trip, guard on, median (ns) | 15 runs | 2255.00 [2223.00, 2271.00] | 2289 | 2292 |
| stats_secpol | round trip, guard off, p99 (ns) | 15 runs | 23700.00 [23553.00, 24310.00] | 26832 | 28616 |
| stats_secpol | round trip, guard on, p99 (ns) | 15 runs | 23744.00 [23483.00, 24172.00] | 25453 | 68264 |
| stats_secpol | guard on / off median ratio | 15 runs | 1.00 [0.99, 1.04] | 1.13 | 1.23 |
| stats_secpol | benign soak 300 s | - | 0 alerts, 0 response records | - | SENSOR_FRAME 0->13986 |
