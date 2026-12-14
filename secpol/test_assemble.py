"""Tests for secpol/assemble.py: learned SAFE-CUT permissions must never
silently return into the secure policy (review finding F10).
Run from secpol/:  python -m unittest test_assemble -v
"""
import unittest

import assemble

GENERATED = """type sc_launchd_t;
type sc_resp_mgr_t;
type sc_ids_t;
derive_type sc_launchd_t sc_resp_mgr sc_resp_mgr_t;
"""

ABILITIES = """allow sc_launchd_t self:ability {
    signal:0,9,15
    getid
};
allow sc_resp_mgr_t self:ability {
    nonroot
    getid
};
"""

LEARNED_OK = """# === Rules for type devb_t ============
allow devb_t self:ability {
    pathspace
};

# === Rules for type sc_launchd_t ============
allow sc_launchd_t self:ability {
    signal:0,9,15
};

# === Rules for type sc_resp_mgr_t ============
allow sc_resp_mgr_t self:ability {
    nonroot
    getid
    signal:0,9
};

# === Rules for type sc_ids_t ============
allow sc_ids_t self:ability {
    nonroot
    signal:0
};
"""


class AssembleTest(unittest.TestCase):
    def test_valid_inputs_assemble_without_learned_safecut_blocks(self):
        text, dropped = assemble.assemble(LEARNED_OK, GENERATED, ABILITIES)
        self.assertEqual(sorted(dropped), ["sc_ids_t", "sc_launchd_t", "sc_resp_mgr_t"])
        self.assertNotIn("signal:0,9\n", text)
        self.assertIn("allow devb_t self:ability", text)

    def test_renamed_heading_cannot_smuggle_learned_signal9_back(self):
        learned = LEARNED_OK.replace("# === Rules for type sc_resp_mgr_t",
                                     "# === Rules for TYPE sc_resp_mgr_t")
        with self.assertRaises(ValueError):
            assemble.assemble(learned, GENERATED, ABILITIES)

    def test_safecut_rule_outside_its_block_is_rejected(self):
        learned = LEARNED_OK.replace(
            "allow devb_t self:ability {\n    pathspace\n};",
            "allow devb_t self:ability {\n    pathspace\n};\n"
            "allow sc_resp_mgr_t self:ability { signal:9 };")
        with self.assertRaises(ValueError):
            assemble.assemble(learned, GENERATED, ABILITIES)

    def test_every_generated_type_must_have_been_dropped(self):
        learned = LEARNED_OK.split("# === Rules for type sc_ids_t")[0]
        with self.assertRaises(ValueError):
            assemble.assemble(learned, GENERATED, ABILITIES)

    def test_withheld_abilities_rejected_even_from_reviewed_file(self):
        for bad in ("allow sc_resp_mgr_t self:ability { nonroot signal:9 };\n",
                    "allow sc_ids_t self:ability { nonroot signal:0 };\n"):
            with self.assertRaises(ValueError):
                assemble.assemble(LEARNED_OK, GENERATED, ABILITIES + bad)

    def test_getid_only_in_root_launcher_block(self):
        nonroot_getid = ABILITIES.replace(
            "allow sc_launchd_t self:ability {\n    signal:0,9,15\n    getid\n};",
            "allow sc_launchd_t self:ability {\n    signal:0,9,15\n};\n"
            "allow sc_launchd_t self:ability {\n    nonroot\n    getid\n};")
        with self.assertRaises(ValueError):
            assemble.assemble(LEARNED_OK, GENERATED, nonroot_getid)


if __name__ == "__main__":
    unittest.main()
