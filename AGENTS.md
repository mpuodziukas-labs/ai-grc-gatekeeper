# Contributing (agents and humans)

This repository is a mapping and a set of technical controls. Keep it that way.

## When a rule changes

Change all of these in the same change:

1. The rule in `policies/rules.yaml`.
2. Its row in `CONTROLS_MATRIX.md`.
3. Its ticket in `RISK_REGISTER.md`.
4. Its row in the threats table of `THREAT_MODEL.md`.
5. The test in `tests/test_compliance.py`, and a mutant in `tests/mutants.py` if the control is new.

`src/ci_gate.py` fails the build when these disagree.

## Before you hand work back

- Run `bash check.sh` and paste its last line (`CHECK: GREEN` or `CHECK: RED`) into your report.
- Regenerate `controls.json` with `python3 src/export_controls.py` after any matrix edit. Never edit it by hand.
- Use synthetic fixtures only. No real personal data, no real keys, no real customer names.
- Never write the words compliant, certified or audit ready. Say what the code checks and what it does not.
- Never commit on main. Work on a branch.
