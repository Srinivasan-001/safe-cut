# SAFE-CUT — safety-preserving attack containment for QNX 8.0

When a component of a mixed-criticality vehicle system is compromised, SAFE-CUT
cuts only the IPC paths the attack needs, and never the paths a safety
function depends on. Every server enforces revocations itself, using the sender
identity the QNX kernel reports (`_msg_info.pid` / `type_id`), and refuses
revoked messages with `EPERM` before the handler runs.

**Status: Milestone 3** — closed loop on target (detect → plan (min-cut) →
enforce → verify → confirm / roll back / escalate, hash-chained audit log),
now with every process under its own uid via a root launcher, an attack probe,
an independent reachability oracle, baselines and planner scaling. Stage 2 adds a
kernel type policy (QNX secpol) on a separate image: channel rules generated from
the declared topology, so the kernel refuses connects outside it (4/4 refused,
M3 5/5 and M2 43/43 on that image; detect-to-contain median 25.18 ms over 30 runs). Three stage-2 limitations remain open
(see Known limitations).
Evidence: [`docs/M3_EVIDENCE.md`](docs/M3_EVIDENCE.md), raw output in `results_m3/`,
`results_secpol*/`, `results_stage1_v3/` and `results_stats_summary.md`.

## M3 privilege separation

`sc_launchd` is installed root-owned in `/data/var/safecut` and started once as
root with `-d <deploy dir>`. It starts node *n* as uid/gid 2000+*n* after
dropping root for good (real, effective and saved ids checked), with a clean
environment, no inherited descriptors and resource limits. Client-only nodes
(sensor, telematics, infotainment, IDS) lose the right to register a public
channel, inheritably across exec. Each shared-memory object is owned by its
only writer (`0644`; vehicle state by group 2100). The launcher owns the
registry; the audit log lives in root-owned `/data/var/safecut/audit`, writable
only by the response manager. It accepts fixed-format requests authorised from
kernel-reported credentials: the operator (owner of the deploy dir) may start,
stop, reset the audit log and run the probe; the response manager alone may
ask it to kill an unregistered helper in the session of one of its nodes.

```sh
# once, as root (see docs/M3_EVIDENCE.md for the exact steps)
/data/var/safecut/sc_launchd -d /data/home/qnxuser/safecut
# as the operator
./sc_ctl status | start [-t a|e] [-A] [-m] [-X] [-S] [-c N] | stop | attack | reset-audit
./m3_check.sh
```

Without the launcher everything still runs as one uid (legacy M2 mode); with an
unprivileged launcher (`./sc_launchd -d $PWD`) the control path is exercised but
uids are not separated, and `m3_check.sh` says so.

## M2 closed loop

1. **Detect** (`sc_ids`, telemetry from every guard, 20 ms poll):
   R1 IMMOBILIZE accepted while moving · R2 refused sender from an unregistered
   pid, attributed to a node by session id (`ConnectClientInfo`) · R3 AEB brake
   requests out of proportion to sensor frames · R4 registry rebinding.
2. **Plan** (`lib/sc_plan.c`): Edmonds-Karp min-cut on the attacker-reach graph
   generated from `config/topology.json` (`host/gen_topology.py` → `lib/sc_topo_gen.c`).
   Safety arcs (always, or while moving) and control arcs have infinite capacity.
   If every cut needs a safety arc the result is **CONFLICT**.
3. **Enforce**: node-keyed revocation entries tagged with the plan id. Servers
   also enforce a default-deny allowlist of the declared arcs.
4. **Verify** on live telemetry: guard ACK of the table version, attack frozen,
   safety arcs permitted, periodic safety arcs still flowing. A cut that stops a
   safety arc is **rolled back**. A safety arc that is permitted but stalled
   keeps the cut and is recorded as STALL.
5. **CONFLICT** → minimal-risk maneuver (brake + steering, 2 m/s² to standstill),
   then re-plan at standstill and isolate the node by revocation. The MRM stays latched.
6. **Escalate**: an unregistered helper of a contained node is killed. Registered
   nodes and the response manager are never killed.

Run `scripts\deploy.ps1 -Run` (M2 check) or `-Run -Check m1_check.sh`.

## System

| Process | Role | Safety-relevant |
|---|---|---|
| `sc_sensor_sim` | wheel speed / radar / crash sensor (client) | source |
| `sc_aeb` | automatic emergency braking | yes |
| `sc_brake_rm` | brake resource manager (BRAKE_REQ, IMMOBILIZE, BRAKE_STATUS) | sink |
| `sc_steer_rm` | steering resource manager | sink |
| `sc_modem_rm` | shared modem: eCall + data uplink | sink (shared) |
| `sc_ecall` | emergency call (UN R144) | yes |
| `sc_tcu_app` | telematics app, `-a` = compromised (sends IMMOBILIZE) | no |
| `sc_infotainment` | infotainment | no |
| `sc_ids` | detection rules R1–R4, alerts to resp (`-m` monitor only) | no |
| `sc_resp_mgr` | planner, enforcement, verification, MRM, audit log | — |

Tools: `sc_collect` (graph from `ConnectServerInfo`), `sc_revoke`, `sc_tel`, `sc_bench`,
`sc_audit_verify`, `sc_launchd` / `sc_ctl` (M3 launcher), `sc_attack` (probe run as the
telematics uid), `sc_uidprobe` (root-only probe of the QNX permission facts used),
`sc_eval` (baselines and planner scaling, judged by the oracle in `lib/sc_reach.c`).

## Build and run

```powershell
# Windows host with QNX SDP 8.0
cmd /c "call %USERPROFILE%\qnx800\qnxsdp-env.bat && make"
python -m unittest discover -s host -p "test_*.py"
powershell -ExecutionPolicy Bypass -File scripts\deploy.ps1 -Target <vm-ip> -Run
```

`deploy.ps1 -Run` copies the binaries to the target and runs `scripts/m2_check.sh`:
unit tests plus six scenarios (compromised telematics, helper evasion, compromised
AEB → CONFLICT → MRM, verifier rollback, modem stall, latency, guard cost).
Use `-Check m1_check.sh` for the M1 check and graph conformance, and
`-Check m3_check.sh` (launcher running) for M3: attack probe, the M2 scenarios
under separate uids, property tests, baselines and scaling. Evidence is copied
to `results/`.

## Guard policy

- Default deny: only arcs declared in `config/topology.json` are accepted;
  traffic from an unregistered pid is refused and counted per sender.
- Control-plane arcs (IDS→resp, operator→resp, resp→brake/steer MRM) are never
  revocable. A safety arc is only cut by an entry naming its exact message type.
- Table unreadable or corrupt → declared safety arcs only.
- Operator revocations need an explicit source node, cannot target the response
  manager, and are refused on any safety or control arc (`-X` fault injection
  allows safety arcs to demonstrate rollback).
- The brake actuator refuses IMMOBILIZE while the vehicle moves and clamps
  deceleration to 10 m/s², whatever the sender.

## Live dashboard

`host/dashboard/` is a host-side page that shows the system live: the declared
IPC topology with per-arc guard traffic, revoked arcs, compromised or isolated
nodes, the audited incident steps, the response time, the safety-chain and
eCall status, and the hash-chained audit trail.

    python host/dashboard/server.py --target stage1    # or --target secpol
    # open http://127.0.0.1:8765/

- It uses only the Python standard library and polls the target over one ssh
  session about four times a second.
- It reads only what the system already writes: `sc_tel dump` and the logs.
  Nothing on the target changes to support it.
- Its scenario buttons run fixed `start_all.sh` / `stop_all.sh` command lines.
- The server listens on 127.0.0.1 only. It refuses a foreign Host header
  (403) and a POST without its `X-SafeCut` header (403), and it never passes
  request text to a shell.

Screenshots from live runs on the Stage 1 VM:
- `docs/img/dashboard_scenario_A_telematics_cut.png`;
- `docs/img/dashboard_scenario_C_conflict_mrm.png`.

Demo video: https://youtu.be/P_s5XPA2JE0

Submission material: [`docs/DEMO_SCRIPT.md`](docs/DEMO_SCRIPT.md) (3-minute video shot list) and [`docs/DEVPOST_WRITEUP.md`](docs/DEVPOST_WRITEUP.md).

## What is new, and what is not

**Not new, and not claimed:** max-flow/min-cut (Edmonds-Karp), min-cut
containment with uncuttable arcs (used for attack graphs and, for example, by
the IAM tool containment-cut), intrusion detection (our rules are simple
inputs), revocation lists and allowlists, per-process uids, QNX secpol, secpol
generated from an observed or declared topology (also shown by other QNX
hackathon entries), and the minimal-risk maneuver as a safe state.

**The contribution is their combination into one closed loop on QNX:**
1. When a component is judged compromised, SAFE-CUT computes at run time,
   **per vehicle mode**, the cheapest set of message-type revocations that cuts
   it off from every safety-critical actuator port. The arcs a safety function
   depends on (AEB braking chain, eCall) are hard constraints, not costs.
2. When no such cut exists, it reports a **safety-security CONFLICT** and turns
   it into a minimal-risk maneuver. It then re-plans at standstill, where the
   moving-only chains are relaxed.
3. The plan is enforced by every QNX server on **kernel-reported sender
   identity**, then **verified on live telemetry and rolled back** if it harmed
   safety.
4. The guard allowlist, the kernel secpol policy and the planner graph are
   generated from **one declared topology**.

Closest work found (sources in docs/M3_EVIDENCE.md section 11):
- Vehicle intrusion response systems such as REACT (2024) choose from a
  catalogue of responses using risk/cost scores. SAFE-CUT computes the
  response as a cut and treats safety dependencies as constraints.
- Red-Zone (2019) argues that the response is itself safety-critical;
  SAFE-CUT makes that executable.
- AUTOSAR IdsM covers detection and reporting.
- QNX entries such as QSplintNX filter statically by identity.

This comparison covers only public sources; the Devpost gallery could not be
read automatically.

## Threat model and trusted base

The attacker controls one non-safety component (code execution under its uid
and type) or one safety node (scenario C). Out of scope: the kernel, a root
compromise, physical access and covert channels.

| Component | Trusted for | If compromised (stated, not mitigated unless noted) |
|---|---|---|
| QNX kernel, procnto | sender identity, uids, secpol | everything; out of scope |
| sc_launchd (root) | starting nodes under their uids, kill broker | full control of SAFE-CUT. Its kill ability is bounded by code, not by the policy (F4) |
| sc_resp_mgr (uid 2010) | the only writer of the revocation table | can cut moving-only safety arcs or engage the MRM (a safe state, but an availability attack), and can rebuild the unkeyed audit chain. **It can no longer cut eCall:** the guard refuses to revoke always-on safety arcs whatever the table says (tested, `test_guard`) |
| sc_ids (uid 2009) | raising alerts | can trigger false responses (bounded by the planner: never a cut of a safety arc) or stay silent (no containment) |
| sensor / vehicle state (uid 2001) | speed | a forged speed of 0 relaxes the moving-only constraints |
| guard library (in each server) | enforcement in that server | a compromised server can lie in its own telemetry |

## Standards context (mapping, not a compliance claim)

SAFE-CUT is a prototype, not a certified mechanism. The mapping below shows
where it would sit. Clause-level references must be checked against the
standards before any claim is made.

| Concern | Standard | SAFE-CUT element |
|---|---|---|
| Freedom from interference between mixed-criticality software (communication) | ISO 26262 (functional safety) | per-arc revocation that keeps the safety chains intact; per-process uids and secpol |
| Safe state when the fault cannot be contained | ISO 26262 | CONFLICT → minimal-risk maneuver → standstill |
| Detecting and responding to cybersecurity events, incident response | ISO/SAE 21434 | IDS → plan → enforce → verify → audit |
| Asset and item definition for threat analysis | ISO/SAE 21434 (TARA) | the declared topology, with its safety chains, as the asset model |
| Detect and respond to cyber attacks on vehicles in the field | UN Regulation No. 155 | the closed loop, with a hash-chained audit trail |
| Emergency call must keep working | UN Regulation No. 144 (AECS) | eCall arcs are uncuttable in the planner **and** in the guard |

## Known limitations (stated honestly)

1. **Separate uids; secpol only on the stage-2 image.** With the launcher, a compromised node cannot
   write or unlink another node's shared memory, signal other nodes, touch the
   audit log or become root (22/22 probe actions refused). It can still
   *connect* to any public channel and send messages; those are filtered by the
   per-server guard, not by the kernel. On the separate stage-2 image a secpol
   policy makes the kernel refuse connects outside the declared topology
   (docs/M3_EVIDENCE.md section 10); the Stage 1 VM runs without it. The node uids need traverse
   access to the deploy directory (an ACL on the operator's home was added).
   Without the launcher, all processes share one uid as in M2.
2. **Audit log** is an unkeyed SHA-256 chain. It detects edits and resumes
   across restarts; a broken log is kept as `audit.log.broken`. Someone who can
   rewrite the whole file can rebuild a valid chain.
3. **CONFLICT means no cut.** In 10 of 16 baseline cases (compromised safety
   node or shared safety server) no cut exists that keeps every needed safety
   arc. SAFE-CUT then does not cut; it performs a controlled stop. Whether that
   is the right trade-off is a system-level decision; the baselines that do cut
   there remove needed safety arcs (kill 9/16, block-all-egress 5/16).
4. **MRM is latched.** A release by an authenticated operator is not implemented.
5. **Planner model** covers request flows and the declared induced flows only.
   Reply data and shared server state are not modelled.
6. **Pulses.** A forged UNBLOCK pulse can only cancel a request that is actually
   in flight (tracked rcvids). The stage-2 policy was not checked against pulses.
9. **Open stage-2 security limitations** (docs/M3_EVIDENCE.md 10.6, not resolved):
   - **F3 (measured):** a helper that calls `setsid()` is still contained, so
     every message is refused, but it is neither attributed
     (`suspect=none`) nor killed.
   - **F4:** the launcher's root `signal:9` is bounded only by the broker's
     code, not by the policy.
   - **F5:** every operator login can reach `pathspace`, limited by
     `allow_attach` to the one name `safecut_bench`.
   - The getsid-error branch (F6) is compiled and reviewed but no run has
     exercised it. The three-attempt path was exercised (scenario H).
7. **Scope.** Detection rules are simple inputs, not a contribution. Covert
   channels are out of scope. SAFE-CUT is not a certified safety mechanism.
8. **Timing.** Measured in a VMware guest and indicative only.

## Licence

Apache-2.0 (to be added with the public repository).
