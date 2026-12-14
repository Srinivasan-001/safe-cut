"""Tests for gen_secpol.py: topology.json -> QNX security policy (secpol language)."""
import json
import os
import unittest

import gen_secpol as g

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

PROTO = '''
static const char *const chan_names[SC_NODE_COUNT] = {
    [SC_NODE_NONE]     = "",
    [SC_NODE_A]        = "safecut_a",
    [SC_NODE_B]        = "safecut_b",
    [SC_NODE_C]        = "safecut_c",
};
'''

TOPO = {
    "nodes": ["sc_a", "sc_b", "sc_c"],
    "edges": [
        {"from": "sc_a", "to": "sc_b", "types": ["X"]},
        {"from": "sc_a", "to": "sc_b", "types": ["Y"]},
        {"from": "sc_b", "to": "sc_c", "types": ["Y"]},
    ],
    "control_edges": [
        {"from": "sc_c", "to": "sc_a", "types": ["Z"]},
        {"from": "sc_operator", "to": "sc_c", "types": ["Z"]},
        {"from": "sc_bench", "to": "sc_bench", "types": ["Z"]},
    ],
}


def rules(topo=TOPO):
    return g.build(topo, g.parse_chan_names(PROTO), probe_as="sc_a", broker="sc_c")


class Build(unittest.TestCase):
    def test_every_declared_arc_becomes_one_connect_rule(self):
        r = rules()
        self.assertIn(("sc_a_t", "sc_b_t"), r["connect"])
        self.assertIn(("sc_b_t", "sc_c_t"), r["connect"])

    def test_control_arcs_are_allowed(self):
        self.assertIn(("sc_c_t", "sc_a_t"), rules()["connect"])

    def test_nothing_undeclared_is_allowed(self):
        r = rules()
        app = {("sc_a_t", "sc_b_t"), ("sc_b_t", "sc_c_t"), ("sc_c_t", "sc_a_t")}
        launcher = {(g.OPERATOR_TYPE, g.LAUNCHER_TYPE), ("sc_c_t", g.LAUNCHER_TYPE)}
        operator = {(g.OPERATOR_TYPE, "sc_c_t"), (g.OPERATOR_TYPE, g.OPERATOR_TYPE)}
        self.assertEqual(r["connect"], app | launcher | operator)
        self.assertNotIn(("sc_a_t", "sc_c_t"), r["connect"])

    def test_operator_tools_map_to_the_operator_login_type(self):
        self.assertIn((g.OPERATOR_TYPE, "sc_c_t"), rules()["connect"])

    def test_only_the_response_manager_and_operator_reach_the_launcher(self):
        to_launcher = {c for c, s in rules()["connect"] if s == g.LAUNCHER_TYPE}
        self.assertEqual(to_launcher, {g.OPERATOR_TYPE, "sc_c_t"})

    def test_every_node_type_derives_from_the_launcher_and_the_probe_is_the_tcu(self):
        self.assertEqual(rules()["derive"], {"sc_a": "sc_a_t", "sc_b": "sc_b_t",
                                             "sc_c": "sc_c_t", "sc_attack": "sc_a_t"})

    def test_only_servers_attach_their_channel_name(self):
        self.assertEqual(rules()["attach"], {"sc_a_t": "/dev/name/local/safecut_a",
                                             "sc_b_t": "/dev/name/local/safecut_b",
                                             "sc_c_t": "/dev/name/local/safecut_c",
                                             g.LAUNCHER_TYPE: "/dev/name/local/safecut_launchd"})

    def test_client_only_node_cannot_attach(self):
        topo = dict(TOPO, control_edges=[])
        self.assertNotIn("sc_a_t", rules(topo)["attach"])

    def test_unknown_node_is_rejected(self):
        topo = dict(TOPO, edges=[{"from": "sc_a", "to": "sc_nope", "types": ["X"]}])
        with self.assertRaises(g.PolicyError):
            rules(topo)

    def test_unknown_probe_or_broker_is_rejected(self):
        with self.assertRaises(g.PolicyError):
            g.build(TOPO, g.parse_chan_names(PROTO), probe_as="sc_x", broker="sc_c")
        with self.assertRaises(g.PolicyError):
            g.build(TOPO, g.parse_chan_names(PROTO), probe_as="sc_a", broker="sc_x")


class Render(unittest.TestCase):
    def test_text_is_deterministic_and_complete(self):
        text = g.render(rules())
        self.assertEqual(text, g.render(rules()))
        self.assertIn("type sc_a_t;", text)
        self.assertIn("derive_type sc_launchd_t sc_attack sc_a_t;", text)
        self.assertIn("allow sc_a_t sc_b_t:channel connect;", text)
        self.assertIn("allow_attach sc_b_t /dev/name/local/safecut_b;", text)
        self.assertNotIn("allow sc_a_t sc_c_t:channel connect;", text)

    def test_real_topology_generates(self):
        with open(os.path.join(ROOT, "config", "topology.json")) as f:
            topo = json.load(f)
        with open(os.path.join(ROOT, "lib", "sc_proto.c")) as f:
            chans = g.parse_chan_names(f.read())
        r = g.build(topo, chans, probe_as="sc_tcu_app", broker="sc_resp_mgr")
        self.assertIn(("sc_tcu_app_t", "sc_brake_rm_t"), r["connect"])
        self.assertNotIn(("sc_tcu_app_t", "sc_steer_rm_t"), r["connect"])
        self.assertNotIn(("sc_tcu_app_t", "sc_resp_mgr_t"), r["connect"])
        self.assertNotIn("sc_tcu_app_t", r["attach"])
        self.assertNotIn("sc_sensor_sim_t", r["attach"])


if __name__ == "__main__":
    unittest.main()
