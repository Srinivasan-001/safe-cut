"""graph_diff: compare the declared SAFE-CUT topology with the collected graph.

The collector (tools/sc_collect.c, runs on the QNX target) reports the
connections that actually exist between SAFE-CUT processes, as seen by the
kernel (ConnectServerInfo), optionally annotated with message types observed
by the guards. This tool checks that graph against config/topology.json.

Usage:  python graph_diff.py <declared.json> <collected.json>
Exit:   0 = conforms, 1 = differences found, 2 = usage/input error
"""
import json
import sys


def _edge_key(edge):
    return (edge["from"], edge["to"])


def diff(declared, collected):
    declared_edges = {_edge_key(e): set(e.get("types", [])) for e in declared["edges"]}
    # Control-plane edges (alerts, MRM, operator) exist only while SAFE-CUT is
    # responding: allowed when present, never required.
    control_edges = {_edge_key(e): set(e.get("types", [])) for e in declared.get("control_edges", [])}
    allowed_edges = {k: declared_edges.get(k, set()) | control_edges.get(k, set())
                     for k in set(declared_edges) | set(control_edges)}
    collected_edges = {_edge_key(e): e for e in collected.get("edges", [])}
    # external_edges (procnto, slogger2, ...) are deliberately not compared.

    present_nodes = {n["name"] for n in collected.get("nodes", [])}
    missing_nodes = sorted(n for n in declared["nodes"] if n not in present_nodes)

    missing = sorted([list(k) for k in declared_edges if k not in collected_edges])
    unexpected = sorted([list(k) for k in collected_edges if k not in allowed_edges])

    unexpected_types = []
    for key, edge in sorted(collected_edges.items()):
        if key not in allowed_edges or "types" not in edge:
            continue
        extra = sorted(set(edge["types"]) - allowed_edges[key])
        if extra:
            unexpected_types.append({"edge": list(key), "types": extra})

    ok = not (missing or unexpected or unexpected_types or missing_nodes)
    return {
        "ok": ok,
        "missing_nodes": missing_nodes,
        "missing": missing,
        "unexpected": unexpected,
        "unexpected_types": unexpected_types,
    }


def _print_report(r):
    print("graph conforms to declared topology" if r["ok"] else "graph DOES NOT conform")
    for n in r["missing_nodes"]:
        print(f"  missing process : {n}")
    for a, b in r["missing"]:
        print(f"  missing edge    : {a} -> {b}")
    for a, b in r["unexpected"]:
        print(f"  UNDECLARED edge : {a} -> {b}   (hidden dependency)")
    for item in r["unexpected_types"]:
        a, b = item["edge"]
        print(f"  undeclared types: {a} -> {b}: {', '.join(item['types'])}")


def main(argv):
    if len(argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        with open(argv[1]) as f:
            declared = json.load(f)
        with open(argv[2]) as f:
            collected = json.load(f)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    report = diff(declared, collected)
    _print_report(report)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
