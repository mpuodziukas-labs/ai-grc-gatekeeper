# Threat model

This models the threats that the code in this repository addresses, and says plainly what it does not. It is a mapping and a set of technical controls. It is not an attestation and not a legal opinion.

`src/ci_gate.py` fails the build if a threat row names a control that is not in `CONTROLS_MATRIX.md`, a ticket that is not in `RISK_REGISTER.md`, or a test that does not exist, or if a rule in `policies/rules.yaml` appears in no threat row.

## Scope and assets

In scope: the policy gate (`src/policy_gate.py`), the rules file (`policies/rules.yaml`), the human approval step (`Gate.approve`, `Gate.release`), the audit ledger (`src/audit_ledger.py`) and the CI gate (`src/ci_gate.py`).

Assets worth protecting:

- The decision an action receives: a DENY must not turn into an ALLOW, and a PENDING must not be released without a different, listed human.
- The rules file and the documents that describe it (`CONTROLS_MATRIX.md`, `RISK_REGISTER.md`, this file).
- The ledger: the record of what was decided and who approved.
- Data in the action itself: outbound text, spend amounts, retrieval sources.

Actors: a requester (an AI agent or the process driving it) whose input is untrusted, an approver (a human on the approver list), and a maintainer who edits rules and documents.

## Data flow

```mermaid
flowchart LR
  subgraph B1["Boundary 1: untrusted requester"]
    REQ["Requester action: id, type, requester, fields"]
  end
  subgraph B2["Boundary 2: gate process"]
    EVAL["Gate.evaluate: evaluate_action"]
    OUT{"Outcome"}
    ALLOW["ALLOW"]
    DENY["DENY"]
    PEND["PENDING with approval id"]
    REL["Gate.release: hash match, single use"]
  end
  subgraph B3["Boundary 3: policy files, edited by a maintainer"]
    RULES[("policies/rules.yaml")]
  end
  subgraph B4["Boundary 4: human approver"]
    APR["Approver: Gate.approve"]
  end
  subgraph B5["Boundary 5: log storage"]
    LEDGER[("out/ledger.jsonl: Ledger.append")]
    VERIFY["audit_ledger verify"]
  end
  subgraph B6["Boundary 6: repository and CI"]
    CI["ci_gate.py"]
  end
  REQ --> EVAL
  RULES --> EVAL
  EVAL --> OUT
  OUT --> ALLOW
  OUT --> DENY
  OUT --> PEND
  PEND --> APR
  APR -->|"approved"| REL
  REL --> LEDGER
  ALLOW --> LEDGER
  DENY --> LEDGER
  PEND --> LEDGER
  APR --> LEDGER
  LEDGER --> VERIFY
  VERIFY --> CI
  RULES --> CI
```

## Trust boundaries

| Id | Boundary | What crosses it | What the code does there |
|---|---|---|---|
| B1 | Requester to gate | An action as a JSON object | Treated as untrusted. Unknown fields, missing fields, wrong types and unknown action types are denied (FAIL-CLOSED). |
| B2 | Inside the gate | The decision and the approval state | Deny beats approval beats allow. Approvals live in memory for the life of the process. |
| B3 | Rules and documents to gate and CI | The rules file, the matrix, the register, this file | A malformed rules file exits 2. The CI gate checks that rules, matrix, register, tests and this file agree. It does not judge whether a rule is good. |
| B4 | Approver to gate | An approver name and an approval id | The approver must differ from the requester and be on the approver list. The name is a plain string here, not an authenticated identity. |
| B5 | Gate to log storage | Ledger entries | Each entry carries the hash of the one before it. `verify` finds edit, delete, reorder and insert. Tail truncation needs a recorded head hash. |
| B6 | Repository to CI | A pull request or a push | `bash check.sh` runs the tests, the mutation check, the CI gate and the controls export check. |

## Threats

Mapping is the author's judgment; confirm against the published list.

| Threat | Boundary | OWASP LLM Top 10 (2025) | Control | Ticket | Tests | Residual risk |
|---|---|---|---|---|---|---|
| T-01 Agent calls a tool nobody reviewed | B1 | LLM06 Excessive Agency | R-TOOL-003 | GRC-101 | `test_unlisted_tool_denied`, `test_allowlisted_tool_allowed` | The allowlist covers the tool name only. It does not inspect arguments or what an allowed tool does. |
| T-02 Email address or SSN-shaped number leaves in outbound text | B1 | LLM02 Sensitive Information Disclosure | R-PII-001 | GRC-104 | `test_pii_email_blocked`, `test_pii_ssn_blocked`, `test_pii_clean_text_passes` | One regex for two common shapes. Other personal data, or text split to dodge the pattern, passes. |
| T-03 Confidential material leaves in outbound text | B1 | LLM02 Sensitive Information Disclosure | R-LABEL-007 | GRC-104 | `test_label_marker_denied` | Matches three marker words in the text. Unmarked confidential content passes. |
| T-04 Spend above the per-action limit | B1 | LLM10 Unbounded Consumption | R-SPEND-002 | GRC-105 | `test_spend_over_limit_pending`, `test_spend_at_limit_allowed`, `test_spend_under_limit_allowed` | The limit is per action. Many small actions are not summed. |
| T-05 Production deploy without a human sign-off | B1, B4 | LLM06 Excessive Agency | R-DEPLOY-004 | GRC-103 | `test_production_deploy_pending`, `test_staging_deploy_allowed` | Depends on the environment field being set honestly by the caller. |
| T-06 Message to an external audience sent without review | B1, B4 | LLM05 Improper Output Handling, LLM06 Excessive Agency | R-EXTSEND-005 | GRC-108 | `test_external_send_pending`, `test_internal_send_allowed` | Depends on the audience field being set honestly. The approver reads the action, but no code checks the approver read it. |
| T-07 Retrieval from a source nobody vetted | B1 | LLM04 Data and Model Poisoning | R-RAG-006 | GRC-102 | `test_unapproved_rag_source_denied`, `test_approved_rag_source_allowed` | Only the source name is checked. Content inside an approved source is not inspected. |
| T-08 Approval reused for a different or repeated action | B4 | LLM06 Excessive Agency | Human approval | GRC-107 | `test_approval_replay_to_different_action_refused`, `test_approval_happy_path_releases_once` | Approvals are held in memory and are lost when the process ends. |
| T-09 Requester approves their own action, or an unlisted person approves | B4 | LLM06 Excessive Agency | Human approval | GRC-107 | `test_separation_of_duties`, `test_unlisted_approver_refused` | The approver is a plain string. Anyone who can claim a listed name can approve. |
| T-10 Ledger entries edited, removed, reordered or inserted | B5 | none | Audit ledger | GRC-106 | `test_edit_detected`, `test_delete_detected`, `test_reorder_detected`, `test_insert_detected`, `test_truncate_tail_needs_anchor` | No signature. Whoever can rewrite the whole file and the recorded head hash can rewrite history. |
| T-11 Malformed, unknown or missing input is treated as allowed | B1 | none | Evaluation order and fail-closed | none | `test_unknown_field_denied`, `test_missing_rule_field_denied`, `test_malformed_rules_file_exit_2` | Actions of a known type that match no rule are allowed. This is a deny list plus allowlists, not default-deny. |
| T-12 An approval path is used to get around a deny | B2 | LLM06 Excessive Agency | Evaluation order and fail-closed | none | `test_deny_beats_pending`, `test_precedence_deny_over_pending_over_allow` | Holds only for the rules written. A missing rule is not caught here. |
| T-13 A rule changes while its mapping, ticket or test is left behind | B3, B6 | none | CI gate | none | `test_ci_gate_fails_when_rule_removed_from_matrix`, `test_ci_gate_fails_when_ticket_missing` | The gate checks that records exist and agree. It does not check that a rule is correct or that a threat row is complete. |

## Not covered

- Prompt injection. The gate never reads model input or model output for instructions. It judges the structured fields of an action only.
- Supply chain of dependencies. The code uses the Python standard library only, but nothing here checks the interpreter, the operating system or the CI runner image.
- Data and model poisoning beyond the source-name allowlist in T-07. Training data, fine-tuning data and retrieved content are out of scope.
- Anything about model weights: theft, tampering, extraction or provenance.
- Vector and embedding weaknesses, system prompt leakage and misinformation. No control here addresses them.
- Compute, token and rate limits other than the per-action spend limit.
- Authentication of requesters and approvers, signatures on ledger entries, and persistent approval storage.
- No MITRE ATLAS mapping has been done.
- Legal questions, such as whether a law applies to a system or what must be reported.
