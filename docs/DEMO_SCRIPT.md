# SAFE-CUT — demo video script (target 3:00)

Every number spoken below is a measured result from this repository. The
source is given in [brackets]; it is not to be read aloud. Do not round up,
and do not say "always" or "guaranteed". The narration says "in our tests".

## Before recording (checklist)

1. Boot the **secpol** VM, the strongest configuration. Get its IP with
   `mkqnximage --getip` and update `TARGETS["secpol"]` in
   `host/dashboard/server.py` if it changed. Or use the Stage 1 VM.
2. Run `python host/dashboard/server.py --target secpol` and open
   http://127.0.0.1:8765/ in a browser window at 1920×1080, zoom 100%.
3. Press **Stop**, then **Normal driving**, once, so the page is warm.
4. Have a terminal ready with ssh to the target, a large font, a dark theme,
   in `/data/safecut` (or `~/safecut` on Stage 1).
5. Recorder: OBS, 1080p, 30 fps. Record the narration separately and lay it
   over the video afterwards, which is easier than talking live.
6. Each scenario takes about 20–30 s on the VM. Record each one as its own
   clip and speed up the quiet waiting parts (show a "2×" badge on screen).
   **Never cut away the moment an arc turns red.**

## Shot list

| # | Time | On screen | Narration (about 130 words per minute) |
|---|---|---|---|
| 1 | 0:00–0:15 | Title card: "SAFE-CUT — cut what the attacker needs, never what safety needs. QNX 8.0". Then the dashboard with Normal driving: blue dashes flowing | "A modern car runs braking, steering and emergency calls next to telematics and infotainment, on the same computer. When one of those parts is hacked, the usual answer is to kill it or block it. In a moving car, that can take a safety function down with it." |
| 2 | 0:15–0:35 | Slowly highlight the blue arcs (sensor → AEB → brake/steer; crash → eCall → modem), then the grey ones | "SAFE-CUT knows the car's declared message graph and which paths safety depends on: automatic braking, lane keeping and the eCall emergency call. Every QNX server checks each message against the sender identity the kernel reports, and refuses anything revoked before its handler runs." |
| 3 | 0:35–1:05 | Press **A: compromised telematics**. Telematics turns ⚠ COMPROMISED, one arc goes red with ✕, and the chips run Detected › Min-cut plan › Enforced › Verified. Zoom on the response-time tile | "Here the telematics unit is compromised and tries to immobilise the car. SAFE-CUT detects it, computes a minimum cut over the graph, with safety paths as uncuttable, and revokes exactly one path: telematics to the brake, IMMOBILIZE. Contained in about 24 milliseconds. Braking is still alive, and the emergency call still gets through." [A: 23.0 / 24.1 ms live; median 25.18 ms over 30 runs, results_stats_summary.md] |
| 4 | 1:05–1:20 | Press **B**. Chip: "Helper killed". Show the audit line `ESCALATE ... killed` | "If the attacker forks a helper to escape the cut, the kernel-reported session gives it away. It is attributed and killed, and every step is written to a hash-chained audit log." |
| 5 | 1:20–2:05 | Press **C: compromised AEB**. The AEB turns red and the brake and steering nodes show ▼ MRM. Chips: Safety-security conflict › Minimal-risk maneuver › Standstill › Min-cut plan › Verified › Isolated. Pause on "Safety-security conflict" | "Now the hard case: the attacker is inside the automatic emergency brake itself, sending phantom brake commands. Cutting it off while moving would remove braking. SAFE-CUT detects this conflict and refuses to cut a safety path while the car moves. It brings the car to a controlled stop within milliseconds of the alert. Only at standstill does it cut the AEB off, verify the cut, and keep eCall working." [C: 4.0 ms alert→MRM, live] |
| 6 | 2:05–2:30 | Terminal: show the `m3_check` summary with `kernel refused all 4 connections` and `M2 result: 43 passed` | "Underneath, it is plain QNX. Every component runs under its own user id. A kernel security policy generated from the same graph makes the kernel itself refuse connections outside the declared topology: four of four refused in our tests. The full regression suite passes 43 of 43 on both builds." [results_secpol_v4] |
| 7 | 2:30–2:50 | A card with the baseline table (kill / block / SAFE-CUT) and the overhead line | "Compared with simply killing the process across 16 compromise cases, killing lost a needed safety path in 9 and lost eCall in 6. SAFE-CUT did neither, and stopped the car in the cases where no safe cut existed. The guard costs about 41 nanoseconds per message, with no measurable round-trip overhead." [M3_EVIDENCE §3; stats: 41 ns, on/off ratio 1.00–1.01] |
| 8 | 2:50–3:00 | Closing card: "SAFE-CUT — QNX 8.0, C, open source", the repo URL and "Known limitations: see README" | "SAFE-CUT: contain the attacker, keep the car safe." |

## Things not to say (honesty rules)

- Do not say "always contained": SAFE-CUT cuts the attacker off in 6 of 16
  cases and performs a controlled stop in 11 of 16. Say that.
- Do not call it "production-ready", "certified" or "ISO 26262 compliant".
  The standards section is a mapping, not a compliance claim.
- Do not call it "real hardware": it runs on QNX 8.0 in a VMware VM with a
  simulated vehicle.
- Do not say a detached helper is caught: F3 is an open gap (README, known
  limitations).

## B-roll and backup

- If a live take fails, use the screenshots in `docs/img/` for shots 3 and 5,
  and say "recorded run".
- Terminal clips worth showing:
  - `./m3_check.sh | grep -E "PASS|M2 result|M3 result"`;
  - `tail logs/sc_resp_mgr.log` during scenario C.
