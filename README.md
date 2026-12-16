# AI GRC Gatekeeper

Shows: on synthetic actions, AI agent actions can be checked against written policy before they run. Every decision lands in a hash-chained log that shows edits, deletions in the middle and reorders. Truncation at the end shows only against a head hash you keep outside the writer's reach, see Limitations. The build fails when a control, its mapping or its test goes missing.

<!-- if-then:begin sha=b0ca556b -->
Detects a changed entry in the audit ledger of allow, deny and pending decisions.

| if | then | expect |
|---|---|---|
| you want to see a planted one-byte edit (a-003 changed to a-009) in a copy of the ledger caught | run `bash scripts/planted-demo.sh` | exit 1, last lines below |

```text
LEDGER TAMPERED at seq 3: hash mismatch: entry content was changed
```

| caught | limit |
|---|---|
| ledger entry seq 3 flagged: hash mismatch, entry content was changed | Integrity, not authenticity: the ledger has no signature, and entries cut from the end are caught only if the head hash was recorded elsewhere. |

Exit 1 here is the gate holding this repo's own planted cases. It does not grade any other result.
<!-- if-then:end -->

Run it in about a minute: `bash check.sh` (one measured run took 60 s wall clock on the author's Mac; a loaded machine takes longer. No test pins this timing).

This repository is a mapping and a set of technical controls. It is not an attestation and not a legal opinion.

## The problem

Teams are letting AI agents call tools, send messages, spend money and deploy code. Policy documents say "a human approves production changes" and "no personal data leaves", but nothing in the pipeline checks it. The log that would show what happened can be edited after the fact. A reviewer is left to trust a slide. This repo shows the smallest working version of the alternative. It has rules a machine can enforce. It has a human approval step that cannot be self-served or replayed. It has a log that shows tampering. It has a CI check that keeps the paperwork and the code in step.

## Quickstart

```sh
make test
```

`make selftest` runs the planted-bug check: each planted bug must make the tests fail.

## What each module shows

| Module | What it shows | How you can see it |
|---|---|---|
| `src/policy_gate.py` | Seven written rules decide each action: deny, wait for a human, or allow. Deny beats wait, wait beats allow. An action with an unknown field, a missing field, a NaN amount or a malformed rules file is denied. An action of a known type that matches no rule is allowed: the rules are a deny list plus two allowlists, not default-deny (see Limitations). A bad rules file stops the run with exit 2. A requester cannot approve their own action, and an approval works for one action only. | `python3 src/policy_gate.py evaluate examples/actions.jsonl --ledger out/ledger.jsonl` |
| `src/audit_ledger.py` | Each log entry carries the hash of the one before it. An edit, delete, reorder or insert changes the chain and `verify` says where. | `python3 src/audit_ledger.py verify out/ledger.jsonl` |
| `src/ci_gate.py` | Every example action gets the decision its `expect` field states, the ledger verifies, every rule is mapped in `CONTROLS_MATRIX.md` to a test that exists, every rule has a `RISK_REGISTER.md` ticket, and every rule is exercised by at least one example. | `python3 src/ci_gate.py` |
| `src/export_controls.py` | `controls.json` is derived from the mapping table in `CONTROLS_MATRIX.md`, and `--check` fails when the committed file has drifted. | `python3 src/export_controls.py --check` |
| `THREAT_MODEL.md` | Data flow, trust boundaries and a threat table that ties each threat to a control, a ticket and tests. `src/ci_gate.py` fails the build when a row names something that does not exist or a rule has no row. | `python3 src/ci_gate.py` |

## Real output

`bash check.sh` (tests, then mutation check, then CI gate, then controls export check):

```
== tests
.........................................................................
----------------------------------------------------------------------
Ran 110 tests in 2.527s

OK
== mutants
baseline: unmutated copy passes
  killed   deny downgraded to allow
  killed   prev_hash left out of the entry hash
  killed   separation of duties removed
  killed   unknown-field fail-closed removed
  killed   ci_gate always exits 0
  killed   regex operator disabled
  killed   approver list check removed
  killed   denial does not void the record
  killed   denial approver check removed
  killed   denial allowed after release
  killed   denied record can be approved again
  killed   release ignores denied state
  killed   approval replay binding removed
  killed   ledger sequence check removed
  killed   ledger prev_hash link check removed
  killed   ledger hash recompute removed
  killed   malformed rules exit code changed to 0
  killed   controls matrix check skipped
  killed   spend limit off by one (gt becomes gte)
  killed   negate flag ignored
  killed   head anchor check removed
  killed   ledger append forgets the previous hash
  killed   unexercised-rule check removed
  killed   missing threat model not a failure
  killed   threat control lookup removed
  killed   threat ticket lookup removed
  killed   rule-without-threat-row check removed
  killed   threat ticket must name the control check removed
  killed   threat test must belong to the control check removed
  killed   threat row without a test check removed
  killed   stray threat table line check removed
  killed   pipe-less threat table line check removed
  killed   matrix-wide test existence check removed
  killed   controls.json drift check removed
  killed   missing-field fail-closed removed
  killed   NaN amount fail-closed removed
  killed   non-finite gt limit accepted in rules
  killed   boolean version accepted in rules
  killed   approval id type check removed
  killed   ledger append I/O error left unwrapped
mutants 40/40 killed
== ci gate
CI GATE: decisions match expect: 15/15
CI GATE: ledger chain intact, head matches the hash written this run: yes
CI GATE: rules mapped in CONTROLS_MATRIX.md with an existing test: 7/7
CI GATE: rules with a RISK_REGISTER ticket: 7/7
CI GATE: threat rows checked against matrix, register and tests: 13
CI GATE: GREEN
== controls export
EXPORT: controls.json matches CONTROLS_MATRIX.md
CHECK: GREEN
```

The policy gate on the synthetic actions in `examples/actions.jsonl`:

```
ALLOW    a-001    -
DENY     a-002    R-TOOL-003
ALLOW    a-003    -
DENY     a-004    R-PII-001
DENY     a-005    R-PII-001
ALLOW    a-006    -
PENDING  a-007    R-SPEND-002 approval=APR-0001-bebea164
ALLOW    a-008    -
PENDING  a-009    R-DEPLOY-004 approval=APR-0002-45eb0a6e
PENDING  a-010    R-EXTSEND-005 approval=APR-0003-248bfef0
ALLOW    a-011    -
DENY     a-012    R-RAG-006
DENY     a-013    R-LABEL-007
DENY     a-014    FAIL-CLOSED
DENY     a-015    R-EXTSEND-005,R-PII-001
SUMMARY total=15 allow=5 deny=7 pending=3
```

Verifying the ledger, then changing one byte in a copy and verifying again:

```
$ cp out/ledger.jsonl out/ledger_copy.jsonl
$ sed -i.orig '3s/a-003/a-009/' out/ledger_copy.jsonl
$ python3 src/audit_ledger.py verify out/ledger.jsonl
LEDGER OK: chain intact          (exit 0)

$ python3 src/audit_ledger.py verify out/ledger_copy.jsonl
LEDGER TAMPERED at seq 3: hash mismatch: entry content was changed          (exit 1)
```

## How an auditor reproduces it

1. Clone the repository. You need `python3` (3.9 or newer) and `bash`. Nothing is installed.
2. Run `bash check.sh`. It ends with `CHECK: GREEN` and exit code 0, or `CHECK: RED` and exit code 1.
3. Read `policies/rules.yaml`. Each rule has an id, a severity, a match and an effect. Change one, for example lower the spend limit from 500 to 100, and run `bash check.sh` again to see the tests and the CI gate notice.
4. Run the policy gate command above, then `python3 src/audit_ledger.py verify out/ledger.jsonl`. Copy the ledger, edit one character in the copy, verify the copy. It exits 1 and names the entry.
5. Open `CONTROLS_MATRIX.md`. Pick a row, open the named test in `tests/test_compliance.py`, and confirm it checks what the row says.

`policies/rules.yaml` is written as JSON on purpose. JSON is a subset of YAML 1.2, so any YAML tool reads it and the Python standard library parses it with no extra package. JSON has no comments, so field meanings are documented here and in `CONTROLS_MATRIX.md`.

To make the check block merges, set the `compliance-gate` job in `.github/workflows/grc_gate.yml` as a required status check on the deploy branch in repository settings. A failing gate then blocks merge to that branch.

## Held-out result

Held-out: 12/19 match (6/12 defective actions caught, 6/7 sound actions passed). Reproduce with `python3 heldout.py`. The 19 actions in `heldout/` are a fixed, author-written set. Git shows the order: `git log --format='%h %ad %s' --date=short -- src/policy_gate.py heldout` lists the case-set commit after the last commit to the gate. Nothing in the repository shows the labels were written before the gate was first run on them. Six defective actions got through. They are an email written out in words (h04) and a nine-digit number with no dashes in an SSN sentence (h05). They are also a "do not distribute" marker the word list does not hold (h08) and a send to audience `customer` (h10). The last are deploys to `Production` (h15) and `prod` (h16), because the production rule matches the exact string `production`. One sound action was blocked: "unrestricted" contains the word "restricted" and trips R-LABEL-007 (h07).

## Honesty statement

- Every count in this repository comes from running the code. `bash check.sh` reproduces the test count, the mutant count and the 15/15, 7/7 and 7/7 results shown above.
- The mutation check shows the tests have teeth. It breaks the code on purpose in 40 named ways, such as turning a deny into an allow or removing the separation-of-duties check. Each break must make a test fail. Early on, two ledger checks survived because other checks covered for them, so two tests now isolate them. All 40 mutants are now killed.
- A gap is reported, never passed. Empty input, an unmapped rule, a rule no example exercises, a malformed rules file or a damaged ledger turns the result RED. The gate never passes quietly.
- Some numbers in this file are tested. `ReadmeDriftTests` in `tests/test_compliance.py` fails when a number no longer matches what the tools print. It checks the test count in the Real output block and the mutant count (40, in four places). It checks every line of the policy gate output (including `SUMMARY`). It checks every line of the CI gate output (15/15, 7/7, 7/7, 13 threat rows). It checks the example and rule counts printed above. No test covers the timing, the Python version, the held-out figures or the tamper demo.
- Hostile input is tested. A NaN amount is denied. A rules file with a non-finite limit or a boolean version is rejected. A ledger path that cannot be written ends in exit 2 with a plain message, not a traceback.

## Limitations

- Integrity, not authenticity. The ledger shows that history changed. It has no signature, so it does not show who wrote an entry. Entries removed from the end are caught only if you recorded the head hash somewhere the writer cannot edit (`verify FILE --head HASH`). Someone who can rewrite the whole file and your record of the head can rewrite history.
- Synthetic actions. The 15 examples are invented to exercise each rule. They are not production traffic, and the pattern rules (email, SSN shape, confidentiality words) catch common shapes only.
- Approver identity is a plain string in this reference, and approvals are held in memory for the life of the process. A real deployment needs authenticated identities and a persistent approval store.
- The spend rule compares one number to one limit. A negative amount is below the limit and is allowed; nothing checks that the amount is the real cost.
- Actions of a known type that match no rule are allowed. The rules are a deny list plus two allowlists, not a default-deny policy.
- The mapping to NIST AI RMF 1.0, ISO/IEC 42001:2023 and Regulation (EU) 2024/1689 is the author's judgment, for an assessor to accept or change. Confirm clause text against the published standard.
- The six held-out misses are listed in Held-out result and have no `RISK_REGISTER.md` tickets: `src/ci_gate.py` requires a ticket per rule, not per known miss.
- The 19 held-out actions are synthetic and author-written, by the same author as the rules. They are not independent of the author's view of what a defect is. The labels are the author's judgement of the rule titles. The count is small, and the result is a rate on these actions only.
- This is not a legal opinion and does not tell you whether any law applies to your system.

## Layout

| Path | Purpose |
|---|---|
| `policies/rules.yaml` | The seven rules, approver list, known fields (JSON) |
| `src/policy_gate.py` | Rule evaluation, fail-closed behaviour, human approval |
| `src/audit_ledger.py` | Append-only hash-chained log and `verify` |
| `src/ci_gate.py` | The CI check over decisions, ledger, mapping and tickets |
| `src/export_controls.py` | Derives `controls.json` from the controls matrix; `--check` detects drift |
| `controls.json` | Machine-readable copy of the controls matrix, generated, not hand-edited |
| `THREAT_MODEL.md` | Scope, data flow, trust boundaries, threat table, what is not covered |
| `AGENTS.md` | Contribution rules for coding agents and humans |
| `tests/test_compliance.py` | The unit tests |
| `tests/mutants.py` | Mutation check |
| `heldout/`, `heldout.py` | 19 held-out synthetic actions with labels, and the one-shot scorer |
| `examples/actions.jsonl` | Synthetic agent actions, each with an `expect` field |
| `CONTROLS_MATRIX.md` | Rule to framework references, evidence and test |
| `RISK_REGISTER.md` | Tickets for the risks the rules address |
| `INCIDENT_RUNBOOK.md` | What to do when the gate fires |
| `SYSTEM_CARD.md` | One page for a VP or lawyer |
| `check.sh` | One command, one verdict |
| `.github/workflows/` | `ci.yml` runs `check.sh`; `grc_gate.yml` runs the CI gate on pull requests |
