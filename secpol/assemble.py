"""Assemble secpol/secure.secpol for the secure image (see docs/M3_EVIDENCE.md).

  1. learned/policy.txt      base-system rules learned by secpolgenerate on the
                             learning image, minus its SAFE-CUT type blocks
  2. base declarations       types and the sshd rule that were in the learning
                             image's initial policy (so not in learned/policy.txt)
  3. safecut.secpol          generated from config/topology.json (gen_secpol.py)
  4. safecut_abilities.secpol reviewed SAFE-CUT abilities
Usage: python assemble.py   (from secpol/), then secpolcompile secure.secpol

The result is validated and NOT written if (review finding F10):
  - the learned SAFE-CUT blocks dropped are not exactly the generated types
    (a changed heading format would otherwise keep a learned block);
  - any kept learned text still names a SAFE-CUT type;
  - any SAFE-CUT type holds a signal ability other than the root launcher, or
    getid other than the root launcher and the response manager (both were
    learned for nodes and are deliberately withheld).
"""
import re
import sys

LAUNCHER = "sc_launchd_t"
GETID_OK = {(LAUNCHER, False), ("sc_resp_mgr_t", True)}   # (type, nonroot block)
SIGNAL_OK = {(LAUNCHER, False)}
SC_NAME = re.compile(r"\bsc_\w+")


def check_abilities(text):
    """Raise ValueError for any withheld SAFE-CUT ability in policy text."""
    for typ, body in re.findall(r"allow\s+(sc_\w+)\s+self:ability\s*\{(.*?)\}", text, re.S):
        toks = body.split()
        nonroot = "nonroot" in toks
        for tok in toks:
            name = tok.split(":")[0]
            if name == "signal" and (typ, nonroot) not in SIGNAL_OK:
                raise ValueError("%s may not hold %s (%s block)"
                                 % (typ, tok, "nonroot" if nonroot else "root"))
            if name == "getid" and (typ, nonroot) not in GETID_OK:
                raise ValueError("%s may not hold getid (%s block)"
                                 % (typ, "nonroot" if nonroot else "root"))


def assemble(learned, generated, abilities):
    """Return (secure policy text, dropped learned type names)."""
    parts = re.split(r"\n(?=# === )", learned)
    is_sc = [re.match(r"# === Rules for type sc_", p) for p in parts]
    kept = [p for p, m in zip(parts, is_sc) if not m]
    dropped = [re.match(r"# === Rules for type (\S+)", p).group(1)
               for p, m in zip(parts, is_sc) if m]
    expected = set(re.findall(r"^type\s+(sc_\w+)\s*;", generated, re.M))
    if set(dropped) != expected:
        raise ValueError("learned SAFE-CUT blocks dropped %s, expected %s"
                         % (sorted(dropped), sorted(expected)))
    for p in kept:
        m = SC_NAME.search(p)
        if m:
            raise ValueError("learned text outside a SAFE-CUT block names %s: %r"
                             % (m.group(0), p.splitlines()[0]))
    out = "\n".join([
        "# SAFE-CUT SECURE image policy, assembled by secpol/assemble.py from:",
        "#  1. learned/policy.txt (SAFE-CUT blocks removed: %s)" % " ".join(dropped),
        "#  2. base declarations from the learning image's initial policy",
        "#  3. safecut.secpol - generated from config/topology.json",
        "#  4. safecut_abilities.secpol - reviewed SAFE-CUT abilities",
        "",
        "# --- 2a. declarations used by the learned base (declared first) ---",
        "type default;", "type sshd_t;", "type user_qnxuser_t;", "",
        "\n".join(kept), "",
        "# --- 2b. base rules from the learning image's initial policy ---",
        "# sshd (uid 47) reads users' authorized_keys: reported by secpolgenerate on the first boot",
        "allow sshd_t self:ability { nonroot iofunc/read };",
        "# A login as the operator gains 'pathspace' (sc_bench registers",
        "# /dev/name/local/safecut_bench; allow_attach limits it to that name).",
        "# KNOWN LIMITATION (review F5): every operator login can reach pathspace,",
        "# not only sc_bench; see docs/M3_EVIDENCE.md.",
        "allow sshd_t self:ability { gain_priv:pathspace };", "",
        "# --- 3. ---", generated,
        "# --- 4. ---", abilities,
    ])
    check_abilities(out)
    return out, dropped


def main():
    def read(p):
        with open(p) as f:
            return f.read()
    try:
        text, dropped = assemble(read("learned/policy.txt"), read("safecut.secpol"),
                                 read("safecut_abilities.secpol"))
    except ValueError as e:
        print("assemble.py: REFUSED:", e, file=sys.stderr)
        return 1
    with open("secure.secpol", "w", newline="\n") as f:
        f.write(text)
    print("secure.secpol written; dropped learned blocks:", " ".join(dropped))
    return 0


if __name__ == "__main__":
    sys.exit(main())
