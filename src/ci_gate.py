"""CI/CD compliance gate. Exit 0 only when every check passes.

Checks:
  1. Every example action gets exactly the decision (and rule ids) its `expect` field states.
  2. The audit ledger written by that run verifies, against the head hash seen at write time.
  3. Every rule is exercised by at least one example.
  4. Every rule id appears in CONTROLS_MATRIX.md with a test name that exists in the test file.
  5. Every rule names a RISK_REGISTER ticket whose block lists that rule id.
  6. THREAT_MODEL.md exists, every table line under Threats is a T-NN row, each row names a
     control from the matrix, a register ticket that names that control (or none), and tests that
     exist and are listed for that control in the matrix, and every rule id appears in some row.
     Every test named in any matrix row must exist.

Exit: 0 green, 1 a check failed, 2 the rules file or the examples are unreadable.
Usage: python3 src/ci_gate.py [--root DIR] [--ledger FILE]
"""
import argparse
import json
import os
import re
import sys

from audit_ledger import Ledger, LedgerError, verify
from export_controls import parse_matrix, table_cells
from policy_gate import Gate, RulesError, load_rules

HERE = os.path.dirname(os.path.abspath(__file__))


def read_text(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def check_decisions(rules, actions, ledger):
    """Return (problems, rule ids fired, number of matching actions, head hash written)."""
    problems, seen, fired, matched = [], set(), set(), 0
    gate = Gate(rules, ledger)
    for action in actions:
        expect = action.get("expect") if isinstance(action, dict) else None
        if not isinstance(expect, dict) or "decision" not in expect or "rule_ids" not in expect:
            problems.append("action %s has no usable expect field" % (action.get("id") if isinstance(action, dict) else "?"))
            continue
        d = gate.evaluate(action)
        seen.add(d["outcome"])
        fired.update(d["rule_ids"])
        if d["outcome"] != expect["decision"] or sorted(expect["rule_ids"]) != d["rule_ids"]:
            problems.append("action %s: expected %s %s, got %s %s" % (
                d["action_id"], expect["decision"], sorted(expect["rule_ids"]), d["outcome"], d["rule_ids"]))
        else:
            matched += 1
    for needed in ("ALLOW", "DENY", "PENDING"):
        if needed not in seen:
            problems.append("no example produced %s, the example set is not a real test" % needed)
    return problems, fired, matched, gate.head


def check_matrix(rules, matrix, test_source):
    problems, mapped = [], 0
    for rule in rules["rules"]:
        rows = [l for l in matrix.split("\n") if l.lstrip().startswith("|") and rule["id"] in l]
        names = re.findall(r"test_[a-z0-9_]+", " ".join(rows))
        if not rows:
            problems.append("rule %s is not mapped in CONTROLS_MATRIX.md" % rule["id"])
        elif not names:
            problems.append("rule %s has a matrix row but names no test" % rule["id"])
        else:
            missing = [n for n in names if "def %s(" % n not in test_source]
            if missing:
                problems.append("rule %s names a test that does not exist: %s" % (rule["id"], missing[0]))
            else:
                mapped += 1
    for row in parse_matrix(matrix):
        for name in row["tests"]:
            if "def %s(" % name not in test_source:
                problems.append("matrix row %s names a test that does not exist: %s" % (row["control"], name))
    return problems, mapped


def check_register(rules, register):
    problems, ticketed = [], 0
    blocks = {}
    for chunk in re.split(r"(?m)^### ", register)[1:]:
        key = chunk.split("\n", 1)[0].split(" ", 1)[0]
        blocks[key] = chunk
    for rule in rules["rules"]:
        block = blocks.get(rule["ticket"])
        if block is None:
            problems.append("rule %s names ticket %s which is not in RISK_REGISTER.md" % (rule["id"], rule["ticket"]))
        elif rule["id"] not in block:
            problems.append("ticket %s does not list rule %s" % (rule["ticket"], rule["id"]))
        else:
            ticketed += 1
    return problems, ticketed


def check_threats(rules, threat_model, matrix, register, test_source):
    """Return (problems, number of threat rows). threat_model is None when the file is missing."""
    if threat_model is None:
        return ["THREAT_MODEL.md is missing"], 0
    matrix_tests = {row["control"]: row["tests"] for row in parse_matrix(matrix)}
    blocks = {}
    for chunk in re.split(r"(?m)^### ", register)[1:]:
        blocks[chunk.split("\n", 1)[0].split(" ", 1)[0]] = chunk
    problems, named = [], set()
    section = re.split(r"(?m)^## Threats[ \t]*$", threat_model, maxsplit=1)[-1].split("\n## ", 1)[0] \
        if re.search(r"(?m)^## Threats[ \t]*$", threat_model) else ""
    rows, header_seen = [], False
    for line in section.split("\n"):
        stripped = line.strip()
        if not stripped or "|" not in stripped:
            continue
        if not stripped.startswith("|"):
            problems.append("threat table line is not a table row, it would be skipped: %s" % stripped[:40])
        elif not header_seen:
            header_seen = True
        elif all(re.fullmatch(r":?-+:?", c) for c in table_cells(stripped) if c):
            continue
        elif re.match(r"T-\d\d(\s|:|$)", table_cells(stripped)[0]):
            rows.append(stripped)
        else:
            problems.append("threat table line does not start with T-NN: %s" % stripped[:40])
    if not rows:
        problems.append("THREAT_MODEL.md has no threat rows")
    for line in rows:
        cells = table_cells(line)
        tid = cells[0].split(" ", 1)[0].rstrip(":")
        if len(cells) != 7:
            problems.append("threat %s does not have 7 columns" % tid)
            continue
        controls = [c.strip() for c in cells[3].split(",")]
        tickets = [c.strip() for c in cells[4].split(",")]
        row_tests = re.findall(r"test_[a-z0-9_]+", cells[5])
        allowed = set()
        for control in controls:
            named.add(control)
            if control not in matrix_tests:
                problems.append("threat %s names control %s which is not in CONTROLS_MATRIX.md" % (tid, control))
                continue
            allowed.update(matrix_tests[control])
            valid = {t for t, b in blocks.items() if control in b}
            known = all(t == "none" or t in blocks for t in tickets)
            if known and not (set(tickets) & valid) and not (not valid and tickets == ["none"]):
                problems.append("threat %s: ticket %s does not name control %s in RISK_REGISTER.md" % (
                    tid, ", ".join(tickets), control))
            if matrix_tests[control] and not row_tests:
                problems.append("threat %s names no test but control %s has tests in CONTROLS_MATRIX.md" % (tid, control))
        for ticket in tickets:
            if ticket != "none" and ticket not in blocks:
                problems.append("threat %s names ticket %s which is not in RISK_REGISTER.md" % (tid, ticket))
        for name in row_tests:
            if name not in allowed:
                problems.append("threat %s names test %s which is not listed for its control in CONTROLS_MATRIX.md" % (tid, name))
    for rule in rules["rules"]:
        if rule["id"] not in named:
            problems.append("rule %s appears in no threat row of THREAT_MODEL.md" % rule["id"])
    return problems, len(rows)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="ci_gate.py")
    parser.add_argument("--root", default=os.path.dirname(HERE))
    parser.add_argument("--ledger", default=None)
    args = parser.parse_args(argv)
    root = args.root
    ledger_path = args.ledger or os.path.join(root, "out", "ledger.jsonl")
    try:
        rules = load_rules(os.path.join(root, "policies", "rules.yaml"))
        raw = [x for x in read_text(os.path.join(root, "examples", "actions.jsonl")).split("\n") if x.strip()]
        actions = [json.loads(x) for x in raw]
        matrix = read_text(os.path.join(root, "CONTROLS_MATRIX.md"))
        register = read_text(os.path.join(root, "RISK_REGISTER.md"))
        test_source = read_text(os.path.join(root, "tests", "test_compliance.py"))
        try:
            threat_model = read_text(os.path.join(root, "THREAT_MODEL.md"))
        except OSError:
            threat_model = None
    except RulesError as exc:
        print("CI GATE: RULES ERROR: %s" % exc)
        return 2
    except (OSError, ValueError) as exc:
        print("CI GATE: INPUT ERROR: %s" % exc)
        return 2
    if not actions:
        print("CI GATE: INPUT ERROR: no example actions")
        return 2

    failures = []
    ledger = Ledger(ledger_path)
    try:
        problems, fired, matched, head = check_decisions(rules, actions, ledger)
    except LedgerError as exc:
        print("CI GATE: LEDGER ERROR: %s" % exc)
        return 2
    failures += problems
    print("CI GATE: decisions match expect: %d/%d" % (matched, len(actions)))

    for rule in rules["rules"]:
        if rule["id"] not in fired:
            failures.append("rule %s is never exercised by examples/actions.jsonl" % rule["id"])

    try:
        ok, bad, reason = verify(ledger_path, expected_head=head)
        if not ok:
            failures.append("ledger failed verify at seq %s: %s" % (bad, reason))
        print("CI GATE: ledger chain intact, head matches the hash written this run: %s" % ("yes" if ok else "NO"))
    except LedgerError as exc:
        failures.append("ledger unreadable after the run: %s" % exc)

    problems, mapped = check_matrix(rules, matrix, test_source)
    failures += problems
    print("CI GATE: rules mapped in CONTROLS_MATRIX.md with an existing test: %d/%d" % (mapped, len(rules["rules"])))

    problems, ticketed = check_register(rules, register)
    failures += problems
    print("CI GATE: rules with a RISK_REGISTER ticket: %d/%d" % (ticketed, len(rules["rules"])))

    problems, threats = check_threats(rules, threat_model, matrix, register, test_source)
    failures += problems
    print("CI GATE: threat rows checked against matrix, register and tests: %d" % threats)

    if failures:
        for line in failures:
            print("FAIL: %s" % line)
        print("CI GATE: RED (%d failure(s))" % len(failures))
        return 1
    print("CI GATE: GREEN")
    return 0


if __name__ == "__main__":
    sys.exit(main())
