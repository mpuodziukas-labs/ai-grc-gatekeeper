#!/bin/bash
# Planted-failure demo for the README first screen: runs on a scratch copy or a temp file,
# never edits the tree. Expected exit code: 1.
s=$(mktemp -d "${TMPDIR:-/tmp}/it.XXXXXX") && python3 src/policy_gate.py evaluate examples/actions.jsonl --ledger "$s/l.jsonl" > /dev/null; sed '3s/a-003/a-009/' "$s/l.jsonl" > "$s/c.jsonl" && python3 src/audit_ledger.py verify "$s/c.jsonl"
