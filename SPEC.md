# SPEC

What this repo must do, and the command that shows it.

| Requirement | Command |
|---|---|
| Unit tests pass for the gate, the ledger, the CI gate and the held-out scorer | `make test` |
| Every planted fault in the gate and its checks is caught by a test | `make mutants` |
| controls.json is rebuilt from CONTROLS_MATRIX.md with no change | `make regen` |
| The held-out set is scored as committed, with no tuning | `make heldout` |
| Tests, mutants, CI gate and controls export give one verdict | `make check` |

## Out of scope

Live agents, real deployments and any action not written by the author. All cases are synthetic.
