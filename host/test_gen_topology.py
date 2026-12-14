"""Tests for gen_topology.py: topology.json -> lib/sc_topo_gen.c."""
import copy
import os
import unittest

import gen_topology as g

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

PROTO = '''
static const char *const node_names[SC_NODE_COUNT] = {
    [SC_NODE_NONE]  = "none",
    [SC_NODE_A]     = "sc_a",
    [SC_NODE_B]     = "sc_b",
    [SC_NODE_C]     = "sc_c",
};
static const struct { uint16_t type; const char *name; } msg_names[] = {
    { SC_MSG_X, "X" },
    { SC_MSG_Y, "Y" },
    { SC_MSG_Z, "Z" },
};
'''

TOPO = {
    "nodes": ["sc_a", "sc_b", "sc_c"],
    "edges": [
        {"from": "sc_a", "to": "sc_b", "types": ["X"]},
        {"from": "sc_b", "to": "sc_c", "types": ["Y", "Z"]},
    ],
    "control_edges": [{"from": "sc_c", "to": "sc_a", "types": ["Z"]}],
    "safety_chains": [
        {"name": "chain", "moving_only": True, "arcs": [["sc_a", "sc_b", "X"], ["sc_b", "sc_c", "Y"]]}
    ],
    "induces": [{"node": "sc_b", "in": "X", "out": [["sc_c", "Y"]]}],
    "critical_ports": [["sc_c", "Y"]],
    "weights": {"Z": 7, "default": 3},
}


class ParseProto(unittest.TestCase):
    def test_maps_names_to_enum_symbols(self):
        nodes, msgs = g.parse_proto(PROTO)
        self.assertEqual(nodes["sc_b"], "SC_NODE_B")
        self.assertEqual(msgs["Z"], "SC_MSG_Z")
        self.assertNotIn("none", nodes)


class Build(unittest.TestCase):
    def setUp(self):
        self.names = g.parse_proto(PROTO)

    def build(self, topo):
        return g.build(topo, *self.names)

    def test_one_arc_per_declared_type_with_flags_and_weights(self):
        m = self.build(TOPO)
        arcs = {(a["src"], a["dst"], a["msg"]): a for a in m["arcs"]}
        self.assertEqual(len(arcs), 4)
        self.assertEqual(arcs[("SC_NODE_A", "SC_NODE_B", "SC_MSG_X")]["flags"], ["SC_ARC_SAFETY_MOVING"])
        self.assertEqual(arcs[("SC_NODE_B", "SC_NODE_C", "SC_MSG_Z")]["flags"], [])
        self.assertEqual(arcs[("SC_NODE_B", "SC_NODE_C", "SC_MSG_Z")]["weight"], 7)
        self.assertEqual(arcs[("SC_NODE_B", "SC_NODE_C", "SC_MSG_Y")]["weight"], 3)
        self.assertEqual(arcs[("SC_NODE_C", "SC_NODE_A", "SC_MSG_Z")]["flags"], ["SC_ARC_CONTROL"])

    def test_always_chain_flag(self):
        t = copy.deepcopy(TOPO)
        t["safety_chains"][0]["moving_only"] = False
        arcs = {(a["src"], a["msg"]): a for a in self.build(t)["arcs"]}
        self.assertEqual(arcs[("SC_NODE_A", "SC_MSG_X")]["flags"], ["SC_ARC_SAFETY_ALWAYS"])

    def test_periodic_types_add_the_periodic_flag(self):
        t = copy.deepcopy(TOPO)
        t["periodic"] = ["X"]
        arcs = {(a["src"], a["msg"]): a for a in self.build(t)["arcs"]}
        self.assertEqual(arcs[("SC_NODE_A", "SC_MSG_X")]["flags"],
                         ["SC_ARC_SAFETY_MOVING", "SC_ARC_PERIODIC"])
        self.assertEqual(arcs[("SC_NODE_B", "SC_MSG_Y")]["flags"], ["SC_ARC_SAFETY_MOVING"])

    def test_rejects_unknown_periodic_type(self):
        self.assert_rejected(lambda t: t.update({"periodic": ["NOPE"]}))

    def test_chains_induces_and_goals_are_emitted(self):
        m = self.build(TOPO)
        self.assertEqual(m["chains"][0]["name"], "chain")
        self.assertEqual(len(m["chains"][0]["arcs"]), 2)
        self.assertEqual(m["induces"], [("SC_NODE_B", "SC_MSG_X", "SC_NODE_C", "SC_MSG_Y")])
        self.assertEqual(m["goals"], [("SC_NODE_C", "SC_MSG_Y")])

    def assert_rejected(self, mutate):
        t = copy.deepcopy(TOPO)
        mutate(t)
        with self.assertRaises(g.TopologyError):
            self.build(t)

    def test_rejects_unknown_node(self):
        self.assert_rejected(lambda t: t["edges"].append({"from": "sc_q", "to": "sc_a", "types": ["X"]}))

    def test_rejects_unknown_message(self):
        self.assert_rejected(lambda t: t["edges"][0]["types"].append("NOPE"))

    def test_rejects_duplicate_arc(self):
        self.assert_rejected(lambda t: t["edges"].append({"from": "sc_a", "to": "sc_b", "types": ["X"]}))

    def test_rejects_chain_arc_not_declared(self):
        self.assert_rejected(lambda t: t["safety_chains"][0]["arcs"].append(["sc_a", "sc_c", "X"]))

    def test_rejects_induce_output_not_declared(self):
        self.assert_rejected(lambda t: t["induces"][0]["out"].append(["sc_a", "Y"]))

    def test_rejects_induce_input_not_accepted_by_node(self):
        self.assert_rejected(lambda t: t["induces"][0].update({"in": "Z"}))

    def test_rejects_goal_port_nobody_sends_to(self):
        self.assert_rejected(lambda t: t["critical_ports"].append(["sc_a", "Y"]))

    def test_rejects_non_positive_weight(self):
        self.assert_rejected(lambda t: t["weights"].update({"Z": 0}))


class Render(unittest.TestCase):
    def test_c_output_contains_tables_and_is_deterministic(self):
        m = g.build(TOPO, *g.parse_proto(PROTO))
        c1, c2 = g.render_c(m), g.render_c(m)
        self.assertEqual(c1, c2)
        self.assertIn('#include "sc_topo.h"', c1)
        self.assertIn("{ SC_NODE_A, SC_NODE_B, SC_MSG_X, SC_ARC_SAFETY_MOVING, 3 }", c1)
        self.assertIn("const sc_topo_t sc_topology", c1)


class RealTopology(unittest.TestCase):
    def test_repository_topology_builds(self):
        import json
        with open(os.path.join(ROOT, "config", "topology.json")) as f:
            topo = json.load(f)
        with open(os.path.join(ROOT, "lib", "sc_proto.c")) as f:
            names = g.parse_proto(f.read())
        m = g.build(topo, *names)
        self.assertGreaterEqual(len(m["arcs"]), 12)


if __name__ == "__main__":
    unittest.main()
