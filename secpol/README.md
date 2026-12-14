# secpol/: provenance of the files

| File | How it was produced |
|---|---|
| `assemble.py`, `test_assemble.py` | SAFE-CUT source (Apache-2.0) |
| `safecut_abilities.secpol` | written by hand for SAFE-CUT and reviewed (see docs/M3_EVIDENCE.md) |
| `safecut.secpol` | generated from `config/topology.json` by `host/gen_secpol.py` |
| `learned/policy.txt`, `learned/unused.txt`, `learned/errors.txt` | **generated** on a QNX 8.0 target (`mkqnximage --secure` learning image, `secpolgenerate`), then copied off the target unchanged |
| `learn.secpol` | written by hand: the small initial policy for the learning image (`--secpol=open`) |
| `secure.secpol` | **generated** by `assemble.py` from `learned/policy.txt` (SAFE-CUT blocks removed) + `safecut.secpol` + `safecut_abilities.secpol` |
| `secure_v1.secpol` | the earlier version of `secure.secpol`, kept as evidence for the F1 review (docs/M3_EVIDENCE.md §10) |

The generated files hold only policy configuration produced with the QNX
security tools (`secpolgenerate`, `secpolcompile`). Their content is
`type`, `allow`, `derive` and ability rules, plus device and path names of
the target image. They contain no QNX source code. The only fixed text from
the tool is its short explanatory header comment.

The compiled `*.bin` policies are build outputs of `secpolcompile` and are
not tracked (see `.gitignore`). Rebuild them with the QNX SDP.
