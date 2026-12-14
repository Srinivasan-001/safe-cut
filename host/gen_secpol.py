"""Generate the SAFE-CUT part of a QNX security policy from config/topology.json.

The same declared topology that produces the guard allowlist
(lib/sc_topo_gen.c) produces kernel-enforced rules:
  - one process type per node, entered by sc_launchd through a derive_type
    rule keyed by the program name (the attack probe gets the TCU's type);
  - 'channel connect' only along declared arcs and control arcs, so a node
    cannot even open a channel the topology does not give it;
  - allow_attach of a node's channel name only for nodes that are servers.
The operator's tools (sc_operator, sc_bench in the topology) run in the
operator's login type. sc_launchd adds two control arcs of its own: the
operator and the response manager (helper-kill broker) may reach it.

Rules every process needs from the base system (abilities, procnto, slogger,
login types) are not generated here: they come from secpolgenerate on a
learning image and are reviewed by hand.

Usage: python gen_secpol.py config/topology.json lib/sc_proto.c out/safecut.secpol
"""
import json
import re
import sys

LAUNCHER = "sc_launchd"
LAUNCHER_TYPE = "sc_launchd_t"
LAUNCHER_CHANNEL = "safecut_launchd"
OPERATOR_TYPE = "user_qnxuser_t"
OPERATOR_NODES = ("sc_operator", "sc_bench")
PROBE = "sc_attack"


class PolicyError(ValueError):
    pass


def parse_chan_names(text):
    """Map node names (sc_x) to channel names (safecut_x) from lib/sc_proto.c."""
    body = re.search(r"chan_names\[[^\]]*\]\s*=\s*\{(.*?)\};", text, re.S)
    if body is None:
        raise PolicyError("chan_names table not found")
    chans = {}
    for chan in re.findall(r'=\s*"(safecut_\w+)"', body.group(1)):
        chans["sc_" + chan[len("safecut_"):]] = chan
    return chans


def build(topo, chans, probe_as, broker):
    nodes = list(topo["nodes"])

    def ptype(name):
        if name in OPERATOR_NODES:
            return OPERATOR_TYPE
        if name not in nodes:
            raise PolicyError(f"unknown node {name!r}")
        return name + "_t"

    for name, role in ((probe_as, "probe_as"), (broker, "broker")):
        if name not in nodes:
            raise PolicyError(f"{role}: unknown node {name!r}")

    connect, servers = set(), set()
    for e in topo.get("edges", []) + topo.get("control_edges", []):
        connect.add((ptype(e["from"]), ptype(e["to"])))
        if e["to"] not in OPERATOR_NODES:
            servers.add(e["to"])
    connect.add((OPERATOR_TYPE, LAUNCHER_TYPE))
    connect.add((ptype(broker), LAUNCHER_TYPE))

    attach = {LAUNCHER_TYPE: f"/dev/name/local/{LAUNCHER_CHANNEL}"}
    for s in servers:
        if s not in chans:
            raise PolicyError(f"no channel name for server {s!r}")
        attach[ptype(s)] = f"/dev/name/local/{chans[s]}"

    derive = {n: ptype(n) for n in nodes}
    derive[PROBE] = ptype(probe_as)
    return {"types": [ptype(n) for n in nodes], "connect": connect,
            "attach": attach, "derive": derive}


def render(r):
    out = ["# SAFE-CUT security policy rules, generated from config/topology.json",
           "# by host/gen_secpol.py. Do not edit: change the topology instead.",
           "", f"type {LAUNCHER_TYPE};"]
    out += [f"type {t};" for t in sorted(r["types"])]
    out += ["", "# sc_launchd starts each program in its node's type"]
    out += [f"derive_type {LAUNCHER_TYPE} {exe} {t};" for exe, t in sorted(r["derive"].items())]
    out += ["", "# Servers may register their channel name"]
    out += [f"allow_attach {t} {path};" for t, path in sorted(r["attach"].items())]
    out += ["", "# Channel connections: declared arcs and control arcs only"]
    out += [f"allow {c} {s}:channel connect;" for c, s in sorted(r["connect"])]
    return "\n".join(out) + "\n"


def main(argv):
    if len(argv) != 4:
        print(__doc__.strip().splitlines()[-1], file=sys.stderr)
        return 2
    try:
        with open(argv[1]) as f:
            topo = json.load(f)
        with open(argv[2]) as f:
            chans = parse_chan_names(f.read())
        text = render(build(topo, chans, probe_as="sc_tcu_app", broker="sc_resp_mgr"))
    except (OSError, ValueError, KeyError) as exc:
        print(f"gen_secpol: {exc}", file=sys.stderr)
        return 1
    with open(argv[3], "w", newline="\n") as f:
        f.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
