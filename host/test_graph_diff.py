"""Unit tests for graph_diff: declared topology vs graph collected on target."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import graph_diff  # noqa: E402

DECLARED = {
    "nodes": ["sc_sensor_sim", "sc_aeb", "sc_brake_rm", "sc_tcu_app"],
    "edges": [
        {"from": "sc_sensor_sim", "to": "sc_aeb", "types": ["SENSOR_FRAME"]},
        {"from": "sc_aeb", "to": "sc_brake_rm", "types": ["BRAKE_REQ"]},
        {"from": "sc_tcu_app", "to": "sc_brake_rm", "types": ["BRAKE_STATUS", "IMMOBILIZE"]},
    ],
    "safety_chains": [["sc_sensor_sim", "sc_aeb", "sc_brake_rm"]],
}


def collected(edges, external=None):
    return {
        "nodes": [{"name": n, "pid": i + 100} for i, n in enumerate(DECLARED["nodes"])],
        "edges": edges,
        "external_edges": external or [],
    }


ALL_EDGES = [
    {"from": "sc_sensor_sim", "to": "sc_aeb"},
    {"from": "sc_aeb", "to": "sc_brake_rm"},
    {"from": "sc_tcu_app", "to": "sc_brake_rm"},
]


class GraphDiffTest(unittest.TestCase):
    def test_control_edges_are_allowed_but_optional(self):
        declared = dict(DECLARED, control_edges=[
            {"from": "sc_tcu_app", "to": "sc_aeb", "types": ["ALERT"]},
            {"from": "sc_aeb", "to": "sc_sensor_sim", "types": ["MRM_ENGAGE"]}])
        present = ALL_EDGES + [{"from": "sc_tcu_app", "to": "sc_aeb", "types": ["ALERT"]}]
        r = graph_diff.diff(declared, collected(present))
        self.assertTrue(r["ok"], r)

    def test_control_edge_with_undeclared_type_is_reported(self):
        declared = dict(DECLARED, control_edges=[
            {"from": "sc_tcu_app", "to": "sc_aeb", "types": ["ALERT"]}])
        present = ALL_EDGES + [{"from": "sc_tcu_app", "to": "sc_aeb", "types": ["CRASH"]}]
        r = graph_diff.diff(declared, collected(present))
        self.assertFalse(r["ok"])
        self.assertEqual(r["unexpected_types"][0]["types"], ["CRASH"])

    def test_identical_graphs_conform(self):
        r = graph_diff.diff(DECLARED, collected(ALL_EDGES))
        self.assertTrue(r["ok"])
        self.assertEqual(r["missing"], [])
        self.assertEqual(r["unexpected"], [])

    def test_missing_edge_is_reported(self):
        r = graph_diff.diff(DECLARED, collected(ALL_EDGES[:2]))
        self.assertFalse(r["ok"])
        self.assertEqual(r["missing"], [["sc_tcu_app", "sc_brake_rm"]])

    def test_undeclared_edge_is_reported_as_hidden_dependency(self):
        extra = ALL_EDGES + [{"from": "sc_tcu_app", "to": "sc_aeb"}]
        r = graph_diff.diff(DECLARED, collected(extra))
        self.assertFalse(r["ok"])
        self.assertEqual(r["unexpected"], [["sc_tcu_app", "sc_aeb"]])

    def test_undeclared_message_type_on_declared_edge_is_reported(self):
        edges = [dict(e) for e in ALL_EDGES]
        edges[2]["types"] = ["BRAKE_STATUS", "BRAKE_REQ"]
        r = graph_diff.diff(DECLARED, collected(edges))
        self.assertFalse(r["ok"])
        self.assertEqual(r["unexpected_types"],
                         [{"edge": ["sc_tcu_app", "sc_brake_rm"], "types": ["BRAKE_REQ"]}])

    def test_edges_to_system_servers_are_ignored(self):
        ext = [{"from": "sc_aeb", "to": "procnto"}, {"from": "sc_tcu_app", "to": "slogger2"}]
        r = graph_diff.diff(DECLARED, collected(ALL_EDGES, ext))
        self.assertTrue(r["ok"])

    def test_missing_process_is_reported(self):
        c = collected(ALL_EDGES)
        c["nodes"] = [n for n in c["nodes"] if n["name"] != "sc_tcu_app"]
        r = graph_diff.diff(DECLARED, c)
        self.assertFalse(r["ok"])
        self.assertEqual(r["missing_nodes"], ["sc_tcu_app"])

    def test_cli_exit_code_reflects_conformance(self):
        script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "graph_diff.py")
        with tempfile.TemporaryDirectory() as d:
            dpath, cpath = os.path.join(d, "declared.json"), os.path.join(d, "collected.json")
            with open(dpath, "w") as f:
                json.dump(DECLARED, f)
            for edges, expected in ((ALL_EDGES, 0), (ALL_EDGES[:1], 1)):
                with open(cpath, "w") as f:
                    json.dump(collected(edges), f)
                rc = subprocess.run([sys.executable, script, dpath, cpath],
                                    capture_output=True).returncode
                self.assertEqual(rc, expected)


if __name__ == "__main__":
    unittest.main()
