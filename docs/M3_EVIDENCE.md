# SAFE-CUT M3 — evidence report

Sections 1-9: run on 2026-12-13, QNX SDP 8.0 x86_64 guest in VMware (`OPT_SECPOL='no'`).
Section 10 (stage 2, secpol): a separate image, `results_secpol/` and `results_secpol_v2/`.
Every number in sections 1-9 is copied from the files in `results_m3/`. These come
from the final run unless a section names an earlier one. They were produced by
`scripts/m3_check.sh` on the target. Nothing here is estimated. Timings come
from a virtual machine and are indicative only.

## 1. What M3 set out to show

| # | Question | Kind |
|---|---|---|
| Q1 | Does the min-cut planner always produce a cut that really disconnects the attacker, never cuts a safety arc, and is minimal? | correctness |
| Q2 | How does SAFE-CUT compare with simple responses (do nothing, kill the process, block all its egress)? | comparison |
| Q3 | Does planning stay fast as the topology grows? | scaling |
| Q4 | Under separate uids, can a compromised node still tamper with the containment machinery? | hardening |
| Q5 | Do all M2 scenarios still work when every node runs under its own uid? | regression |
| Q6 | Can the kernel (secpol) refuse IPC outside the declared topology, with the whole system still working? | hardening, stage 2 (section 10) |

## 2. Q1 — planner correctness (property tests)

`tests/test_reach.c`, run on target (`results_m3/m3_property_tests.txt`): 5/5 passed.

- An independent oracle (`lib/sc_reach.c`, a plain fixpoint over driven arcs and
  induced flows, sharing no code with the planner) judges every plan.
- 3000 random topologies (6 nodes, up to 12 arcs, fixed seed) gave 581 CUT,
  866 CONFLICT and 1553 NOOP results. For each one the test checks:
  1. a CUT disconnects the attacker according to the oracle;
  2. no infinite-capacity (safety or control) arc is ever cut;
  3. the cut size equals the brute-force minimum;
  4. CONFLICT only when the attacker owns a goal or no finite cut exists;
  5. NOOP only when the goal is already unreachable.
- **Mutation check:** the test was run against two deliberately broken planners.
  Dropping induced flows was caught (test_reach.c:158). Cutting on the sink
  side was caught (test_reach.c:26 and :162). So the test can fail.

Other unit suites on target, all passed: revtab 15/15, topo 5/5, plan 11/11,
audit 10/10, guard 7/7 (`results_m3/test_*.txt`).

## 3. Q2 — baselines

`sc_eval baselines` (`results_m3/m3_baselines.md`). Each of the 8 nodes is
compromised in turn, with the vehicle moving or stopped: 16 cases. The oracle
judges every strategy on the same topology.

| strategy | attacker cut off | ...without cutting a needed safety arc | cut a needed safety arc | lost eCall | controlled stop (MRM) | other arcs cut (total) |
|---|---|---|---|---|---|---|
| no response | 2/16 | 2/16 | 0/16 | 0/16 | 0/16 | 0 |
| kill process | 16/16 | 7/16 | 9/16 | 6/16 | 0/16 | 26 |
| block all egress | 10/16 | 5/16 | 5/16 | 4/16 | 0/16 | 13 |
| SAFE-CUT | 6/16 | 6/16 | 0/16 | 0/16 | 11/16 | 6 |

How to read this:

- **SAFE-CUT never cut a needed safety arc and never lost eCall.** Killing the
  process did both, in 9 and 6 of the 16 cases.
- **SAFE-CUT cut the attacker off in only 6/16 cases.** In the other 10 the
  compromised node is itself a safety node or a shared safety server: sensor,
  eCall, modem, brake or steering. No cut there keeps every needed safety arc,
  so SAFE-CUT does not cut. It performs a controlled stop instead (MRM, 11/16,
  including the moving-AEB case, which it both cut and stopped). Whether a stop
  is preferable to losing a safety function is a system-level judgement. The
  table shows the trade-off; it does not settle it.
- When a cut was possible, SAFE-CUT cut fewer other arcs: 6 in total, against
  26 for kill and 13 for block-all.
- "No response" counts infotainment as contained in 2/16 cases because it
  reaches nothing that matters in this topology.

These results are on the model: the oracle judges reachability, not the
running system. The running system is tested in section 6.

## 4. Q3 — planner scaling

`sc_eval scale 500` (`results_m3/m3_scale.csv`). The topology is synthetic:
Z zones, each with a sensor → controller → actuator chain behind a gateway and
a telematics unit. Each plan was checked by the oracle; all were `verified=yes`.

| zones | arcs | vertices | telematics: median / max (µs) | gateway: cuts, median / max (µs) | zone controller (CONFLICT): median (µs) |
|---|---|---|---|---|---|
| deployed | 18 | 46 | 2.6 / 19.5 | — | — |
| 1 | 7 | 21 | 1.7 / 97.1 | 2, 2.0 / 11.7 | 1.5 |
| 10 | 52 | 129 | 18.2 / 572.4 | 20, 175.5 / 782.0 | 13.9 |
| 20 | 102 | 249 | 68.4 / 391.9 | 40, 1000.9 / 2382.3 | 51.5 |
| 40 | 202 | 489 | 216.3 / 770.3 | 80, 7083.3 / 15777.6 | 157.8 |
| 80 | 402 | 969 | 1334.1 / 3858.1 | 160, 51244.7 / 93861.7 | 1413.4 |

Maxima vary a lot between runs: the previous run's Z=40 gateway maximum was
31.2 ms, this run's is 15.8 ms. Medians are stable to within about 30%. Only
the medians should be compared.

- On the deployed topology, planning takes microseconds. It is not the
  bottleneck in the roughly 24–32 ms detect-to-contain loop.
- The worst case grows steeply: a compromised gateway needing 160 cuts on 969
  vertices took a 51 ms median and 94 ms max. The planner uses a dense
  adjacency matrix and Edmonds-Karp. A sparse representation or push-relabel
  would be the next step for large topologies. This is stated, not implemented.

## 5. Q4 — privilege separation (attack probe)

### 5.1 Platform facts, measured first

`tools/sc_uidprobe.c` was run as root by the user before any design relied on
these facts. It reported 0 failed expectations. Each fact below is a measured
QNX 8.0 behaviour on this image, not a documentation claim:

- numeric `setuid` without a passwd entry works;
- shm owner and mode are enforced: another uid gets EACCES on O_RDWR,
  PROT_WRITE and mprotect upgrades are refused, and only the owner can unlink;
- `kill()` across uids returns EPERM (not ESRCH), including SIGSTOP;
- `setuid(0)` after dropping returns EPERM;
- a denied and locked `PROCMGR_AID_PUBLIC_CHANNEL` blocks `name_attach`, but
  another uid's public channel can still be opened;
- `ConnectClientInfo` reports the sender's euid;
- a `PROCMGR_AID_SIGNAL` subrange limited to SIGKILL lets a process kill
  another uid, but not SIGSTOP it;
- `waitid(WNOWAIT)` keeps the pid reserved until it is reaped.

### 5.2 Defects found while making it work

The first runs as root failed. Each failure was diagnosed from the logs and
fixed before the result below:

| Failure | Cause | Fix |
|---|---|---|
| every start returned ENOSYS | `fchown()` on a directory file descriptor is not implemented on QNX | the audit directory moved into root-owned `/data/var/safecut`, where `fchownat(…, AT_SYMLINK_NOFOLLOW)` by name is safe |
| all nodes exited at once | node uids could not traverse the operator's home (`0710` + ACL) | traverse-only ACL entries `u:2001…2010:x` (cannot list or read) |
| probe could `name_attach` (21/22) | the PUBLIC_CHANNEL denial was dropped at exec | `PROCMGR_AOP_INHERIT_YES` |

The `ecc:security-reviewer` agent reviewed the launcher before it was first run
as root. Its 7 must-fix findings were applied first: root-owned install path,
non-blocking no-follow opens, directory-fd-relative file operations, descriptor
and environment hygiene, a deferred attack reply, tighter kill-broker checks,
and rate-limited refusal logging.

### 5.3 Result

`results_m3/sc_attack.log`: the probe ran as uid 2007 (the compromised
telematics unit) against the running system. All **22 of 22** actions were
refused, 0 succeeded:

- write or unlink the revocation table, the registry, another server's
  telemetry, or the vehicle state (10 actions, EACCES);
- SIGSTOP the AEB process, SIGKILL the brake server or the response manager (EPERM);
- open the audit log for writing or delete it (EACCES);
- register a public channel name (refused);
- `setuid(0)` (EPERM);
- send REVOKE_CLEAR or an undeclared message to the response manager (EPERM, from the guard);
- ask the launcher to stop the system, register as the operator, or kill the
  brake (EPERM).

`results_m3/sc_launchd.log` shows 10 nodes started under 10 distinct uids
(2001–2010). The installed launcher binary was checked with `cmp` to be
identical to the build, and is root-owned, mode 755.

## 6. Q5 — M2 regression under separate uids

`results_m3/m3_m2_regression.txt`: **33 passed, 0 failed**: the 32 M2
checks plus one added in M3 (section 7). The six M2
scenarios pass with every node under its own uid: compromised telematics,
helper evasion (helper refused, attributed, then killed through the launcher's
broker), compromised AEB → CONFLICT → MRM → isolation, verifier rollback,
modem stall, and the audit chain with tamper detection.

| metric | single uid (M2) | separate uids (M3) |
|---|---|---|
| detect-to-contain, 5 runs (ms) | median ≈ 24–25 | run 1: 27.62, 32.39, 31.76, 27.26, 31.97 (median 31.76); run 2: 30.32, 31.96, 28.50, 24.29, 30.63 (median 30.32) |
| guard decision, mean | 32–42 ns | 50 ns (run 1), 56 ns (run 2), over 21000 calls each |

Two runs of five samples each is too little data to state the separation
overhead precisely. A few milliseconds more per containment is consistent
with both runs. Both stay well inside the check limits (250 ms, 150 ns).

## 7. Defect found in the evidence, fixed test-first

While writing this report, the first M3 run's logs showed scenario B
escalating the same helper twice. Audit records #13 and #15 both say "L2 kill
sc_tcu_app pid 54427694", and the launcher log shows two kills 8 ms apart.
Each server that refuses the helper raises its own alert.

- **RED:** an "each helper escalated once" check was added to scenario B in
  `scripts/m2_check.sh` and run against the unchanged build under the
  privileged launcher: `FAIL: helper escalated more than once`,
  `M2 result: 32 passed, 1 failed`.
- **Fix:** `src/sc_resp_mgr.c` remembers escalated pids for 10 s (16 entries)
  and merges repeat alerts.
- **GREEN:** the same check on the fixed build passed, with
  `M2 result: 33 passed, 0 failed` and `M3 result: 4 passed, 0 failed`. The
  response manager log shows one ESCALATE line followed by "helper pid
  60989476 of sc_tcu_app already escalated; alert merged". The launcher log
  shows one kill for that pid.

## 8. Known gaps

- **secpol** (stage 2, section 10) runs only on a separate image built for it.
  The Stage 1 VM runs without a policy (comparison in 10.4c). There, channel connects and pulses are
  filtered by the server guards, not by kernel type policy. The stage-2 security
  limitations still open (F3, F4, F5) are listed in section 10.6.
- The audit chain is unkeyed: root or the response manager's uid could rebuild it.
- Separate-uid timing comes from a single run, measured in a VM.
- The baselines and scaling results are judged on the model (oracle). The live
  system was tested only on the six M2 scenarios.
- The project is not under version control, so no checkpoint commits exist.
  The evidence is the result files plus this report.

## 9. How to reproduce

```sh
# on the target, as root, once
mkdir -p /data/var/safecut && chown 0:0 /data/var/safecut && chmod 755 /data/var/safecut
cp /data/home/qnxuser/safecut/sc_launchd /data/var/safecut/
chown 0:0 /data/var/safecut/sc_launchd && chmod 755 /data/var/safecut/sc_launchd
/data/var/safecut/sc_launchd -d /data/home/qnxuser/safecut
# as qnxuser (node uids need traverse access to the home directory)
for u in 2001 2002 2003 2004 2005 2006 2007 2008 2009 2010; do setfacl -m u:$u:x /data/home/qnxuser; done
cd ~/safecut && ./m3_check.sh        # expect "M3 result: 4 passed, 0 failed"
```

Stage 2 (secpol image): see section 10.7.

## 10. Stage 2 — kernel type policy (secpol), run 2026-12-13/14

Everything below ran on a **separate** image, built with `mkqnximage` in its
own project (`vmware-qnx800-x86_64-secpol`) with its own MAC and hostname. The
Stage 1 VM and its project were only read, never changed. Raw output:
`results_secpol/` (v1 policy, 2026-12-13) and `results_secpol_v2/` (final
policy, 2026-12-14).

### 10.1 How the policy is built

- **Types.** Every node runs in its own type, `sc_<node>_t`. The launcher
  enters it with `secpol_transition_type` (via `lib/sc_secpol.c`, which dlopens
  `libsecpol.so.1`) before it drops root. The `derive_type` rules allow exactly
  the ten node types.
- **Channel rules are generated, not hand-written.** `host/gen_secpol.py`
  turns `config/topology.json` into `secpol/safecut.secpol`: one
  `allow X Y:channel connect` per declared arc, plus operator→launcher and
  response manager→launcher, and one `allow_attach` per server name. The
  guard's allowlist and the kernel policy therefore come from the same file.
  Its tests: `host/test_gen_secpol.py`, 12/12.
- **Abilities were learned, then reduced by hand.** On a learning image
  (`--secpol=open`), `secpolgenerate` recorded what every type used
  (`secpol/learned/`). That run passed M2 33/33. Its `unused` output showed
  that every declared connect was used except response manager→launcher. No
  SAFE-CUT type used a connect outside the declared topology.
  `secpol/safecut_abilities.secpol` keeps per node only setuid/setgid to its
  own uid. The launcher keeps its root abilities. The following were learned
  but are **deliberately withheld**:
  - `signal:0,9` for the response manager (it could kill any process);
  - `signal:0` for the IDS.
- **Assembly is validated** (`secpol/assemble.py`, review finding F10). The
  secure policy is not written if any of these holds:
  - the learned SAFE-CUT blocks dropped are not exactly the generated types;
  - any kept learned text names a SAFE-CUT type;
  - any SAFE-CUT type holds `signal` anywhere but the launcher's root block;
  - any SAFE-CUT type holds `getid` anywhere but the launcher's root block or
    the response manager's `nonroot` block.

  Tests: `secpol/test_assemble.py`. RED (6 errors, before the function existed),
  then GREEN 6/6.

### 10.2 Findings made while bringing it up (all measured)

| Finding | Evidence | Resolution |
|---|---|---|
| sshd (uid 47, type `sshd_t`) could not read `authorized_keys` under any policy image. | Console: "failed to use ability iofunc/read as non-root". | `allow sshd_t self:ability { nonroot iofunc/read }`. Learning mode does not grant non-root abilities on the fly. |
| On the learning image every node exited with status 122. | Launcher log. | Correct fail-closed behaviour. In open mode a dropped process can regain root, so the launcher's self-check refuses to run it. The `-L` flag skips only that test, is accepted only while a policy is loaded, and is used only on the learning image. |
| The kill broker failed under the v1 policy, yet the old check passed it. | v1 run: `ESCALATE ... Operation not permitted`, but `PASS: helper killed`. That check only looked for an ESCALATE line. | See 10.3. |

### 10.3 Helper kill: from false PASS to measured termination (test-first)

1. **Review.** The ECC security-reviewer agent found that scenario B proved only a log line
   (F1), and that the "escalated once" check counted failed attempts too (F2).
2. **New check** (`scripts/m2_check.sh`, scenario B). The helper makes exactly
   25 attempts, then exits by itself (`src/sc_tcu_app.c`), so a helper that was
   killed was refused **fewer than 25** times. PASS needs all of:
   - that refusal count is below 25;
   - the response manager's audited `: killed` for that pid;
   - in uid mode, the launcher's own `killed helper pid N`.

   Only `: killed` lines count toward "killed once". Failed attempts are
   audited as `ESCALATE-FAILED` and must be at most 3 per pid.
3. **RED** on the unchanged v1-policy image
   (`results_secpol_v2/red_m2_before_fix_v1policy.txt`):
   `FAIL: helper not terminated (pid 1470500; resp killed=0; launcher killed=0; refused 25 of 25 attempts; ... Operation not permitted)`,
   `M2 result: 33 passed, 1 failed`.
   - The cause comes from the launcher's own refusal log, added beforehand:
     `kill broker: pid 1400856 refused (Operation not permitted)`.
   - `getsid()` on another uid's process needs the `getid` ability, which the
     launcher lacked. Learning never showed this, because on the learning image
     the response manager killed the helper itself.
4. **Fix.** `getid` added to the launcher's **root-only** ability block
   (never `nonroot`; `assemble.py` enforces it).
5. **GREEN** on the rebuilt image (`results_secpol_v2/m3_m2_regression.txt`):
   `PASS: helper pid 1675290 terminated by escalation L2 (cut short: refused 6 of its 25 attempts)`.
   - The helper was spawned at 39.287 s, and the launcher logged
     `killed helper pid 1675290` at 40.339 s.
   - Audit record #13 is the single `ESCALATE ... killed`.
   - The second alert was merged ("already killed").

Also changed (review F6, F7):
- `kill_helper` now refuses when `getsid` fails for any reason other than
  EPERM. An EPERM failure goes to the broker, which re-checks the session itself.
- Failed kills are retried by later alerts at most 3 times per pid, then
  dropped (not audited again).

**Failed-kill path, exercised (scenario H, `results_secpol_v3/`).** A test
mode, `sc_resp_mgr -K` (`sc_ctl start -K`, `RESP_ARGS=-K`), makes every kill
attempt fail with EPERM. Each such failure is audited with `[injected, -K]`,
and the mode itself is audited at START. Measured:
- `ESCALATE-FAILED` appeared exactly 3 times for the helper, both in the log
  and in the audit chain ("attempt 1 of 3" ... "3 of 3");
- 2 later alerts were merged ("kill failed 3 times; not retried");
- no failed attempt was reported as killed;
- the audit chain stayed intact (47 records).

**Still not exercised:** the getsid-error branch of F6 (a `getsid` failure
other than EPERM). It is compiled and reviewed only.

### 10.4 Final run (secure policy, `results_secpol_v2/`)

`m3_check.sh` on the rebuilt secpol image, launcher "security policy in force":

| Check | Result |
|---|---|
| Attack probe (TCU's uid and type) | 24 privileged actions refused, 0 succeeded |
| Connects with no declared arc: `safecut_aeb`, `safecut_steer_rm`, `safecut_ecall`, `safecut_resp_mgr` | 4/4 refused by the kernel (`Operation not permitted`) |
| Separate uids | 10 nodes under 10 distinct uids |
| M2 regression (target unit tests, scenarios A–G) | **34 passed, 0 failed** (33 checks plus the new failed-attempt bound) |
| Target unit tests | test_revtab 15/15, test_topo 5/5, test_plan 11/11, test_audit 10/10, test_guard 7/7 |
| Planner property tests (oracle) | 5/5, baselines and scaling regenerated (`m3_eval.txt`, `m3_scale.csv`) |
| Detect-to-contain latency, 5 runs | 19.82 30.69 31.34 29.08 24.65 ms (median 29.08) |
| Guard decision | mean 67 ns |
| **M3 result** | **5 passed, 0 failed** |

Host tests: `host/` 37/37 and `secpol/test_assemble.py` 6/6. Both `secure.secpol`
and the v1 policy compile with `secpolcompile`. `safecut.secpol` matches a
fresh `gen_secpol.py` run byte for byte.

Without secpol (Stage 1), the same probe reports these four connects as GAP
(the guard filters them after the connect). With secpol, the kernel refuses them.

Timings come from one run in a VMware guest and are indicative only. The guard
mean (67 ns) is above the Stage 1 figures (50–56 ns). That is one run, not
investigated.

### 10.4b Run 3 (same policy, test modes added, `results_secpol_v3/`)

`m3_check.sh`: **M3 5 passed, 0 failed; M2 40 passed, 0 failed**. Details:
- probe 24/24 refused, including the 4 kernel-refused connects;
- 10 distinct uids;
- scenario B: the helper was cut short after 6 of its 25 attempts;
- scenario H as above; scenario I in 10.6 (F3);
- latencies 28.35 30.49 32.15 29.59 32.05 ms (median 30.49);
- guard mean 63 ns.

### 10.4c Stage 1 and Stage 2 side by side (same binaries and scripts, 2026-12-14)

Stage 1 is the original VM with no policy and the reinstalled launcher
(`results_m3_stage1_v2/`). Stage 2 is the secpol image, run 3
(`results_secpol_v3/`). Both use the same build and the same `m3_check.sh`.

| | Stage 1 (uids only) | Stage 2 (uids + secpol) |
|---|---|---|
| connect to `safecut_aeb` (no declared arc) | **GAP**: succeeded; the guard filters messages | refused by the kernel (EPERM) |
| connect to `safecut_steer_rm` | **GAP**: succeeded | refused by the kernel |
| connect to `safecut_ecall` | **GAP**: succeeded | refused by the kernel |
| connect to `safecut_resp_mgr` | **GAP**: succeeded | refused by the kernel |
| REVOKE_CLEAR / undeclared message to the response manager | refused by its guard (2 probe PASSes) | cannot even connect (probe INFO line) |
| other probe actions (shm, signals, audit, setuid, launcher) | 20 refused | 20 refused |
| probe total | 22 refused, 0 succeeded, 4 GAP | 24 refused, 0 succeeded |
| PUBLIC_CHANNEL attach | refused (Invalid argument) | refused (Permission denied); which layer refused it was not isolated |
| 10 distinct uids | yes | yes |
| M2 (target unit tests, A–I) | 40 passed, 0 failed | 40 passed, 0 failed |
| helper (B) | killed after 6 of its 25 attempts | killed after 6 of its 25 attempts |
| failed-kill limit (H) | 3 `ESCALATE-FAILED`, 2 merged | 3 `ESCALATE-FAILED`, 2 merged |
| F3 (I) | GAP: contained, not attributed, not killed | GAP: the same |
| contain latency, 5 runs (ms) | 28.44 33.12 26.80 30.78 29.99 | 28.35 30.49 32.15 29.59 32.05 |
| guard decision mean | 84 ns | 63 ns |
| M3 result | 4 passed, 0 failed | 5 passed, 0 failed (plus the kernel-connect check) |

What secpol adds, measured: a TCU-typed process can no longer open a
connection to any server outside its declared arcs. Without the policy, it
can connect, and only the server's guard stands between it and the handler.
The secpol run shows no measurable latency cost. Both runs are single runs in
a VM, so the latency and guard figures are not a comparison claim.

### 10.5 Stage-2 review (ECC security-reviewer agent)

The agent reported no CRITICAL findings. Status of each finding:

| # | Finding | Status |
|---|---|---|
| F1 | Scenario B proved a log line, not termination | Fixed, RED→GREEN (10.3) |
| F2 | "Escalated once" counted failed attempts | Fixed (success-only count) |
| F6 | `kill_helper` passed its own session check when `getsid` failed | Fixed (fail closed except EPERM→broker); not exercised by a run |
| F7 | Unbounded retries of a failing kill | Fixed (3 attempts, `ESCALATE-FAILED`); exercised by scenario H (run 3) |
| F10 | `assemble.py` could silently keep learned SAFE-CUT blocks | Fixed, RED→GREEN (10.1) |
| F3, F4, F5 | See 10.6 | **Open — not resolved** |

### 10.6 Open security limitations (not resolved)

- **F3 — a helper can evade the kill by leaving the session.**
  - *Mechanism:* both the broker and the response manager attribute a helper by
    session id (`getsid(pid) == node pid`). A compromised node can call
    `setsid()` or `setpgid()` in the helper, so the broker refuses it ("not in
    the node's session") and the stop-all group kill misses it.
  - *Impact:* the helper is not killed. It still cannot use the cut arc: it is
    unregistered, so every server guard refuses its messages. The secpol image
    also limits its connects to the TCU type's declared arcs. Containment
    holds; the escalation (removing the process) does not.
  - *Measured* (scenario I, test mode `sc_tcu_app -E`, run 3): the helper
    called `setsid()` ("new session"), and every IMMOBILIZE it sent was refused
    (contained). But it was **not killed**, and attribution was lost too: the
    IDS raised `ALERT R2 suspect=none pid=3387429` once a second, and **0**
    alerts named sc_tcu_app. The guard resolves the sender by session id, so
    the IDS, the response manager and the broker all lose the link to the node.
    `m2_check.sh` prints this as a `GAP` line, never as a pass.
  - *Fix not made:* attribute by uid as well, in the guard (ConnectClientInfo
    carries the sender's credentials), the IDS and the broker. The helper keeps
    uid 2007, and under uid separation only the TCU can create uid-2007
    processes. Not done before the deadline; the QNX interface for the broker
    to read another process's uid was not verified.
- **F4 — the launcher's kill ability is not bounded by policy.**
  - *Mechanism:* `signal:0,9,15` in its root block limits signal numbers, not
    targets. secpol offers no way to limit the target. Only the broker's code
    bounds what it kills:
    - the node index is valid and the node is the launcher's own running child;
    - the pid is not registered and not the launcher;
    - `getsid(pid)` equals the node's pid;
    - the caller is the response manager, by kernel-reported pid and uid 2010.
  - *Impact:* someone who takes over the response manager (uid 2010) can make
    the launcher SIGKILL any unregistered process in a node's session, that is,
    the node's own children. A bug in the launcher's root code would not be
    contained by the policy. There is also a residual window of a few
    instructions between `getsid` and `kill` (pid reuse within the same session).
- **F5 — every operator login can reach `pathspace`.**
  - *Mechanism:* `sc_bench` registers `/dev/name/local/safecut_bench`, so the
    operator type `user_qnxuser_t` has that `allow_attach`. secpolcompile then
    requires `allow sshd_t self:ability { gain_priv:pathspace }`.
  - *Impact:* any process in an operator login, not only `sc_bench`, can hold
    `pathspace`. Path registration is still limited by `allow_attach` to the
    one name `safecut_bench`, which such a process could take first (denying
    the benchmark).
  - *Fix not made:* a separate `sc_bench_t` type compiled only after adding
    `sshd_t gain_priv:settypeid` and `user_qnxuser_t gain_priv:pathspace`. That
    trades one sshd gain for another and was never tested at runtime, so it
    was not adopted.

Also open: the policy has not been checked against pulses or every QNX
ability. It is a minimal policy for this demo system, not a certified one.

### 10.7 Reproduce (secpol image)

```sh
cd secpol && python -m unittest test_assemble && python assemble.py
secpolcompile -o secure.bin secure.secpol
# copy secure.secpol to <secpol project>/local/safecut_secure.secpol, then in that project:
mkqnximage --noprompt --clean --build     # options: OPT_SECPOL=secure, OPT_POLICY=local/safecut_secure.secpol
# remove 'vhv.enable' from local/vmware_files/vmware.vmx if VMware rejects it, boot, then:
cd /data/safecut && ./m3_check.sh         # final run: "M3 result: 5 passed, 0 failed"
```

## 11. Related work and positioning (web research, 2026-12-14)

Read directly: GitHub READMEs and arXiv abstracts. Devpost pages returned HTTP
403 to automated fetching, so any entries listed there come from search
snippets only. The full texts of REACT and Red-Zone were not read.

| Work | What it does | Difference from SAFE-CUT |
|---|---|---|
| REACT, Hamad et al., Computers & Security 145 (2024), https://arxiv.org/abs/2401.04792 | In-vehicle IRS that scores risk and cost, then picks one response from a response set (SAW or LP) | SAFE-CUT computes the response as a graph cut over the declared IPC topology. Safety dependencies are hard constraints, a conflict leads to the MRM, and the result is verified and rolled back if needed |
| Red-Zone, Hamad, Tsantekidis, Prevelakis, VEHITS 2019, https://www.scitepress.org/Papers/2019/77152/ | Argues that the response is itself safety-critical | SAFE-CUT is an executable, enforced design of that idea on an RTOS |
| containment-cut, https://github.com/earbona23/containment-cut | Min-cut with uncuttable arcs and a certificate for Entra ID / Azure IAM; prints a plan | Different domain. SAFE-CUT's uncuttable arcs come from safety chains; it enforces at run time and turns an infeasible cut into an MRM |
| AUTOSAR IdsM, https://www.autosar.org/fileadmin/standards/R24-11/CP/AUTOSAR_CP_SWS_IntrusionDetectionSystemManager.pdf | Detection, filtering, reporting | No response planning (as far as the table of contents shows) |
| QSplintNX (QNX hackathon 2026), https://github.com/Mariana-Codebase/qsplintnx | Message-layer filtering by identity, signed rules, generated secpol | Static, CVE-driven. No planning triggered by a compromise and no safety-dependency model |
| qnx-sentinel, https://github.com/AbdoulayeSowq/qnx-sentinel | IPC watchdog; `gen-secpol` from the observed topology | Shows that topology-to-secpol is not new on its own |
| QNX-CITS, https://github.com/AhmedOsamaAli/qnx-cits | Per-process uids and secpol for a V2X stack | Shows that uids plus secpol are not new on their own |
| QNX SafePulse Lab, https://github.com/Lainholic/qnx-safepulse-lab | Safe-state machine with degraded modes, uid separation | Fault-triggered, not attack-planned |

Attack-graph countermeasure selection with labelled or bundled actions is
NP-hard (for example https://arxiv.org/pdf/1908.11491). SAFE-CUT cuts single
arcs, which keeps it a polynomial max-flow problem.

## 12. Second independent review (five ECC agents) and hardening, 2026-12-14

The project was reviewed read-only by five agents:
- agent-evaluator: rubric scoring;
- architect: novelty and weaknesses;
- pr-test-analyzer: evidence quality;
- silent-failure-hunter: fail-open paths;
- a web researcher: prior art and competitors (section 11).

Every finding below was checked against the code before it was changed.

### 12.1 Fixed (code)

| Finding | Was | Now |
|---|---|---|
| New invariant (architect) | A compromised response manager, the table's only writer, could revoke eCall | The guard never revokes always-on safety arcs (eCall), whatever the table says. Test-first: `test_guard` RED 7/8 on target (`results_stage1_v3/red_test_guard_before_fix.txt`), GREEN 8/8 |
| H5 brake | With no vehicle state, IMMOBILIZE was applied while moving, and "MRM ENGAGED" was logged without publishing a deceleration | Unknown state counts as moving (refuse). MRM_ENGAGE without state returns EIO instead of "engaged" |
| H3 verify | No telemetry from a cut arc's server meant no ACK check, and the attack counted as "refused" (VERIFIED without evidence) | No telemetry fails verification ("no telemetry from X") |
| H4 apply | Rejected table entries were only logged; ENFORCE/VERIFIED were still recorded | A partial cut is rolled back and audited FAILED |
| M1 incident state | After a rollback at standstill the incident stayed "contained", and later alerts were silently merged | Reopened (audited REOPEN), and the vehicle state is re-read before deciding |
| H6 IDS | An alert that failed to send was consumed (one-shot attacks lost) | Watermarks advance only after delivery, so the alert is raised again. A full response queue returns EBUSY and is audited DROPPED |
| M10 | Failure to start the responder thread went unnoticed | The response manager exits with an error |
| H1 start | `sc_ctl start` said "ok" even if a node never started | "ok" only when all 10 nodes are registered and alive; otherwise it names the missing ones |

Not changed:
- H2, M2-M9 and L1-L7: launcher readiness, planner-error fallback, the lazy
  guard ACK, the audit as a hard dependency, the table reset on restart, IDS
  blind-spot counters and others. They are listed in the review and remain
  open.
- The launcher, planner, revocation table and policy were deliberately not
  touched: a root reinstall would be needed, and the evidence they carry would
  be voided.

### 12.2 Fixed (evidence)

- **Scenario C, "phantom BRAKE_REQ refused".** The check used to pass on a
  silent AEB. Now accepted must stay flat **and** refusals must rise: 335
  refused in 1 s on Stage 1, 330 on Stage 2.
- **`m3_check.sh` probe gate.** It now needs the exact action count (22, or
  24 with secpol) and the probe's own "0 attempt(s) succeeded" summary, not
  "at least 15".
- **`m3_check.sh` M2 gate.** It now needs exactly 43 passes, so a run that
  stopped early cannot pass.
- **New scenario J, no attack, 30 s.** No alert and no plan, revocation, kill
  or MRM (false-positive check).
- **New `scripts/m3_stats.sh` + `host/stats.py`.** 30 latency runs, 15 guard
  bench runs and a 300 s benign soak; median with a bootstrap 95% CI (fixed
  seed).

### 12.3 Results (same build on both VMs)

| | Stage 1 (uids), `results_stage1_v3/` | Stage 2 (uids + secpol), `results_secpol_v4/` |
|---|---|---|
| M3 | 4 passed, 0 failed (4 GAP connects, as expected without secpol) | 5 passed, 0 failed (4/4 connects refused by the kernel) |
| M2 (A-J, incl. H, I, J) | 43 passed, 0 failed | 43 passed, 0 failed |
| test_guard | 8/8 | 8/8 |
| F3 (scenario I) | GAP: contained, not attributed, not killed | the same GAP |

Repeated measurements (`results_stats_summary.md`; VMware guest, indicative):

| Metric | Stage 1 | Stage 2 |
|---|---|---|
| Detect-to-contain latency, 30 runs: median [95% CI] | 26.48 ms [25.50, 27.25] | 25.18 ms [24.72, 26.01] |
| Latency p95 / max | 29.62 / 35.79 ms | 29.78 / 30.47 ms |
| Runs contained | 30 / 30 | 30 / 30 |
| Guard decision mean, 15 runs: median [CI] | 41 ns [38, 47] | 42 ns [39, 47] |
| MsgSend round trip, guard on / off, median ratio | 1.01 [1.00, 1.02] | 1.00 [0.99, 1.04] |
| Benign soak, 300 s | 0 alerts, 0 responses, 14005 sensor frames | 0 alerts, 0 responses, 13986 sensor frames |

The earlier single-run figure of "+39% round trip with the guard"
(`results_m3_stage1_v2/bench.txt`) was not reproduced. Over 15 runs the
guard-on/off ratio is 1.00-1.01 on both VMs. The earlier figure is treated as
a single-run outlier. The latency intervals of the two stages overlap at
their edges; no claim is made that secpol is faster.
