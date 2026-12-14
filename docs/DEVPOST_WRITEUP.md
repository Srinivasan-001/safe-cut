# SAFE-CUT — Devpost write-up (draft)

> Paste each section into the matching Devpost field. Before submitting:
> - replace `<VIDEO_URL>` with the video link;
> - check the category names on the hackathon page. The suggested categories
>   are Automotive & Mobility and Best use of QNX-specific technologies.

**Tagline (short):** When part of a car is hacked, cut only what the attacker needs — never what safety needs. Built on QNX 8.0.

## Inspiration

Cars now run safety functions (automatic emergency braking, lane keeping,
the eCall emergency call) on the same computer as internet-facing telematics
and infotainment. Intrusion detection is maturing, but the *response* is
usually crude: kill the process or block its traffic. Researchers have
argued that the response itself is safety-critical (Hamad et al., Red-Zone,
VEHITS 2019). We wanted a response that a safety engineer could accept: it
contains the attacker without breaking a safety function. When that is
impossible, it says so and stops the car safely.

## What it does

SAFE-CUT is an attack-containment layer for QNX 8.0:

1. **Detect.** An IDS watches guard telemetry from every server. It flags
   refused privileged requests, messages from undeclared senders, and
   phantom safety commands.
2. **Plan.** The response manager models the declared IPC topology as a
   flow graph. It computes a **minimum cut** that separates the attacker
   from every critical port. Arcs that a safety chain needs (braking, lane
   keeping, eCall) are uncuttable. If no such cut exists, that is a
   **safety-security conflict**.
3. **Enforce.** The plan becomes revocation entries in a shared table.
   Every server's guard checks each message against the **sender identity
   the QNX kernel reports** (`_msg_info` pid / type id) and refuses revoked
   traffic with `EPERM` before the handler runs.
4. **Verify or roll back.** It checks on live telemetry that the attack is
   refused and every safety chain is still flowing. If not, it rolls back.
   If the attacker forks a helper, the helper is attributed by session and
   killed (escalation).
5. **Conflict → minimal-risk maneuver.** If the compromised part is itself
   safety-critical (the AEB), SAFE-CUT refuses to cut while moving. It
   brings the vehicle to a controlled stop, then isolates the AEB at
   standstill and keeps eCall alive.
6. **Audit.** Every decision is written to a hash-chained audit log.

A live dashboard shows all of this on the real system: arcs turning red,
nodes marked compromised or isolated, the incident steps, and the audit
trail.

## How we built it (QNX-specific)

- **QNX native message passing** (`MsgSend`/`MsgReceive`, named channels)
  for all ten components.
- **Kernel-reported sender identity:** the guard trusts `_msg_info`, never
  the message body.
- **Privilege separation:**
  - a root launcher starts each component under its own uid/gid, with
    root dropped for good;
  - client-only nodes lose the right to create public channels;
  - shared memory is owned by its only writer.
- **QNX security policy (secpol):** the channel rules are *generated from the
  same declared topology*. On that image the kernel itself refuses connects
  outside the topology.
- **Code:** about 5.5k lines of C (qcc), built with the QNX SDP 8.0
  toolchain. Host tools in Python generate code and policy from one
  `topology.json`, so the code, the policy and the planner cannot drift
  apart.
- **Target:** QNX 8.0 x86_64 on VMware, with a simulated vehicle (sensor,
  AEB, brake, steering, modem, eCall, telematics, infotainment).

## Results (measured on target; VMware guest, indicative)

| | Result |
|---|---|
| Regression suite (10 scenarios, incl. no-attack false-positive check) | **43/43 passed** on both builds |
| M3 privilege-separation checks | 4/4 (uids), **5/5 (uids + secpol)** |
| Unauthorized connects outside the topology | **4/4 refused by the kernel** (secpol) |
| Detect-to-contain, 30 runs | median **25.18 ms** [95% CI 24.72–26.01], 30/30 contained |
| Guard cost per message | ~41 ns; IPC round-trip on/off ratio **1.00–1.01** |
| 5-minute run with no attack | **0** false alerts, 0 responses |
| Unit and property tests | planner checked against an independent reachability oracle on random topologies |

**Against simple responses** (16 compromise cases; the oracle judges
reachability on the model):

| strategy | lost a needed safety arc | lost eCall | attacker cut off | controlled stop |
|---|---|---|---|---|
| kill process | 9/16 | 6/16 | 16/16 | 0/16 |
| block all egress | 5/16 | 4/16 | 10/16 | 0/16 |
| **SAFE-CUT** | **0/16** | **0/16** | 6/16 | 11/16 |

SAFE-CUT trades availability for safety on purpose. Where no safe cut
exists, it stops the vehicle rather than cutting braking. We show this
trade-off openly; we do not hide it.

## Challenges we ran into

- **Identity you can trust.** Message bodies can lie, so the guard uses
  only kernel-reported sender info. Helpers forked by an attacker are
  attributed through their session.
- **Fail-safe, not fail-open.** Two independent agent-assisted reviews
  found silent-failure paths, for example verification passing when
  telemetry was missing, or IMMOBILIZE accepted with unknown vehicle state.
  We fixed each one test-first (failing test first, then the fix) and
  re-ran the full suite on both VMs.
- **A policy that cannot drift.** We generate the secpol rules from the
  topology. A validator refuses any learned permission that would silently
  re-grant SAFE-CUT abilities.
- **Compromised-writer protection.** Even if the response manager itself is
  compromised, the guard never revokes eCall, whatever the table says.

## Accomplishments we're proud of

- **A cut that respects safety.** Safety-preserving min-cut, conflict
  detection, a controlled stop, then isolation at standstill: the whole loop
  runs end to end on QNX.
- **Evidence, not claims:**
  - 43 automated checks per build;
  - 30-run statistics with confidence intervals;
  - an independent oracle for the planner;
  - raw logs in the repo.
- **An honest limitations list:**
  - F3: a helper that leaves its session is contained but not attributed;
  - simulation only;
  - VM timings.

## What we learned

- Containment is a graph problem with *hard* constraints. The interesting
  case is when the constraints conflict.
- QNX's message passing and kernel identity make per-message enforcement
  cheap: tens of nanoseconds.
- Most bugs that matter are silent failures, not crashes.

## What's next

- Run on automotive-grade hardware (for example a Raspberry Pi 4 or an R-Car
  board with QNX 8.0) with real CAN input.
- Close F3 (attribution of detached helpers) through the uid.
- A sparse max-flow for large topologies. Gateway planning grows to tens of
  milliseconds at about 1000 vertices.
- Map the audit trail to ISO/SAE 21434 incident response. The standards
  section in the README is a mapping, not a compliance claim.

## Built with

QNX SDP 8.0 · QNX Neutrino RTOS · C (qcc) · QNX secpol · Python 3 · VMware Workstation · VS Code QNX Toolkit

## Related work (cited)

- REACT, Hamad et al., Computers & Security 2024 (arXiv 2401.04792): it
  selects a response from a set. SAFE-CUT instead computes a cut with
  safety constraints.
- Red-Zone, VEHITS 2019: the argument that the response is safety-critical.
- AUTOSAR IdsM: detection and reporting, without response planning.

Full comparison: `docs/M3_EVIDENCE.md` §11.

Links: code `https://github.com/Srinivasan-001/safe-cut` · video `<VIDEO_URL>`
