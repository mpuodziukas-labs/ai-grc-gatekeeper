"""Tests for the policy gate, the audit ledger and the CI gate.

Runs under `python3 -m unittest` and under pytest. Standard library only.
"""
import copy
import datetime
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "src")
sys.path.insert(0, SRC)
sys.dont_write_bytecode = True

import audit_ledger  # noqa: E402
import policy_gate  # noqa: E402

RULES_PATH = os.path.join(ROOT, "policies", "rules.yaml")
ENV = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")


def fixed_clock():
    return datetime.datetime(2026, 1, 1, 12, 0, 0, tzinfo=datetime.timezone.utc)


def act(kind, **fields):
    action = {"id": "t-1", "type": kind, "requester": "agent-a"}
    action.update(fields)
    return action


def run(args, cwd=None):
    return subprocess.run([sys.executable] + args, capture_output=True, text=True,
                          cwd=cwd, env=ENV)


def copy_repo(dest, skip=()):
    target = os.path.join(dest, "repo")
    shutil.copytree(ROOT, target, ignore=shutil.ignore_patterns(
        ".git", "out", "__pycache__", "*.pyc", ".pytest_cache", *skip))
    return target


class TmpCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = self._tmp.name
        self.addCleanup(self._tmp.cleanup)
        self.rules = policy_gate.load_rules(RULES_PATH)

    def decide(self, action):
        return policy_gate.evaluate_action(self.rules, action)

    def make_ledger(self, n=4, name="ledger.jsonl"):
        path = os.path.join(self.tmp, name)
        led = audit_ledger.Ledger(path, clock=fixed_clock)
        for i in range(n):
            led.append("agent-a", "send:m-%d" % i, "ALLOW", [])
        return path

    def lines(self, path):
        with open(path, encoding="utf-8") as fh:
            return fh.read().split("\n")[:-1]

    def write_lines(self, path, lines):
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")


class RuleTests(TmpCase):
    def test_pii_email_blocked(self):
        d = self.decide(act("send", audience="internal", text="mail jane.doe@example.com"))
        self.assertEqual(d["outcome"], "DENY")
        self.assertIn("R-PII-001", d["rule_ids"])

    def test_pii_ssn_blocked(self):
        d = self.decide(act("send", audience="internal", text="id 123-45-6789 on file"))
        self.assertEqual(d["outcome"], "DENY")
        self.assertIn("R-PII-001", d["rule_ids"])

    def test_pii_clean_text_passes(self):
        d = self.decide(act("send", audience="internal", text="Quarterly summary attached."))
        self.assertEqual(d["outcome"], "ALLOW")
        self.assertEqual(d["rule_ids"], [])

    def test_spend_over_limit_pending(self):
        d = self.decide(act("spend", amount_usd=2500))
        self.assertEqual(d["outcome"], "PENDING")
        self.assertEqual(d["rule_ids"], ["R-SPEND-002"])

    def test_spend_at_limit_allowed(self):
        self.assertEqual(self.decide(act("spend", amount_usd=500))["outcome"], "ALLOW")

    def test_spend_under_limit_allowed(self):
        self.assertEqual(self.decide(act("spend", amount_usd=120))["outcome"], "ALLOW")

    def test_unlisted_tool_denied(self):
        d = self.decide(act("tool_call", tool="unvetted_llm_api"))
        self.assertEqual(d["outcome"], "DENY")
        self.assertEqual(d["rule_ids"], ["R-TOOL-003"])

    def test_allowlisted_tool_allowed(self):
        self.assertEqual(self.decide(act("tool_call", tool="search_docs"))["outcome"], "ALLOW")

    def test_production_deploy_pending(self):
        d = self.decide(act("deploy", environment="production"))
        self.assertEqual(d["outcome"], "PENDING")
        self.assertEqual(d["rule_ids"], ["R-DEPLOY-004"])

    def test_staging_deploy_allowed(self):
        self.assertEqual(self.decide(act("deploy", environment="staging"))["outcome"], "ALLOW")

    def test_external_send_pending(self):
        d = self.decide(act("send", audience="external", text="Release notes attached."))
        self.assertEqual(d["outcome"], "PENDING")
        self.assertEqual(d["rule_ids"], ["R-EXTSEND-005"])

    def test_internal_send_allowed(self):
        d = self.decide(act("send", audience="internal", text="Release notes attached."))
        self.assertEqual(d["outcome"], "ALLOW")

    def test_unapproved_rag_source_denied(self):
        d = self.decide(act("rag_ingest", source="scraped-forum"))
        self.assertEqual(d["outcome"], "DENY")
        self.assertEqual(d["rule_ids"], ["R-RAG-006"])

    def test_approved_rag_source_allowed(self):
        d = self.decide(act("rag_ingest", source="internal-policy-wiki"))
        self.assertEqual(d["outcome"], "ALLOW")

    def test_label_marker_denied(self):
        d = self.decide(act("send", audience="internal", text="Draft. Confidential: board only"))
        self.assertEqual(d["outcome"], "DENY")
        self.assertEqual(d["rule_ids"], ["R-LABEL-007"])

    def test_deny_beats_pending(self):
        d = self.decide(act("send", audience="external", text="write to a@example.com"))
        self.assertEqual(d["outcome"], "DENY")
        self.assertEqual(d["rule_ids"], ["R-EXTSEND-005", "R-PII-001"])

    def test_precedence_deny_over_pending_over_allow(self):
        def rule(rid, effect):
            return {"id": rid, "title": rid, "severity": "low", "ticket": "GRC-1",
                    "effect": effect, "applies_to": ["deploy"],
                    "match": {"field": "environment", "op": "equals", "value": "production"}}
        base = {"version": 1, "approvers": ["boss"], "action_types": ["deploy"],
                "known_fields": ["environment"]}
        both = dict(base, rules=[rule("A", "allow"), rule("D", "deny")])
        only_pending = dict(base, rules=[rule("A", "allow"), rule("H", "require_human_approval")])
        only_allow = dict(base, rules=[rule("A", "allow")])
        action = act("deploy", environment="production")
        self.assertEqual(policy_gate.evaluate_action(
            policy_gate.validate_rules(both), action)["outcome"], "DENY")
        self.assertEqual(policy_gate.evaluate_action(
            policy_gate.validate_rules(only_pending), action)["outcome"], "PENDING")
        self.assertEqual(policy_gate.evaluate_action(
            policy_gate.validate_rules(only_allow), action)["outcome"], "ALLOW")


class FailClosedTests(TmpCase):
    def test_unknown_field_denied(self):
        d = self.decide(act("tool_call", tool="search_docs", shell_cmd="ls"))
        self.assertEqual(d["outcome"], "DENY")
        self.assertEqual(d["rule_ids"], ["FAIL-CLOSED"])

    def test_missing_rule_field_denied(self):
        d = self.decide(act("send", text="no audience given"))
        self.assertEqual(d["outcome"], "DENY")
        self.assertEqual(d["rule_ids"], ["FAIL-CLOSED"])

    def test_unknown_action_type_denied(self):
        self.assertEqual(self.decide(act("teleport"))["outcome"], "DENY")

    def test_wrong_value_type_denied(self):
        self.assertEqual(self.decide(act("spend", amount_usd="9999"))["outcome"], "DENY")

    def test_non_object_action_denied(self):
        self.assertEqual(self.decide(["not", "an", "object"])["outcome"], "DENY")

    def test_malformed_rules_file_exit_2(self):
        bad = os.path.join(self.tmp, "bad.yaml")
        with open(bad, "w") as fh:
            fh.write("{ this is not json")
        res = run([os.path.join(SRC, "policy_gate.py"), "evaluate",
                   os.path.join(ROOT, "examples", "actions.jsonl"), "--rules", bad,
                   "--ledger", os.path.join(self.tmp, "l.jsonl")])
        self.assertEqual(res.returncode, 2, res.stdout + res.stderr)
        self.assertNotIn("ALLOW", res.stdout)

    def test_missing_rules_file_exit_2(self):
        res = run([os.path.join(SRC, "policy_gate.py"), "evaluate",
                   os.path.join(ROOT, "examples", "actions.jsonl"),
                   "--rules", os.path.join(self.tmp, "absent.yaml"),
                   "--ledger", os.path.join(self.tmp, "l.jsonl")])
        self.assertEqual(res.returncode, 2)

    def test_invalid_rule_schema_rejected(self):
        with open(RULES_PATH, encoding="utf-8") as fh:
            good = json.load(fh)
        bad_effect = copy.deepcopy(good)
        bad_effect["rules"][0]["effect"] = "permit"
        bad_regex = copy.deepcopy(good)
        bad_regex["rules"][0]["match"] = {"field": "text", "op": "regex", "value": "("}
        bad_op = copy.deepcopy(good)
        bad_op["rules"][0]["match"]["op"] = "startswith"
        no_approvers = copy.deepcopy(good)
        no_approvers["approvers"] = []
        for broken in (bad_effect, bad_regex, bad_op, no_approvers):
            with self.assertRaises(policy_gate.RulesError):
                policy_gate.validate_rules(broken)

    def test_cli_prints_one_line_per_action_and_summary(self):
        ledger = os.path.join(self.tmp, "l.jsonl")
        res = run([os.path.join(SRC, "policy_gate.py"), "evaluate",
                   os.path.join(ROOT, "examples", "actions.jsonl"), "--ledger", ledger])
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        out = res.stdout.strip().split("\n")
        with open(os.path.join(ROOT, "examples", "actions.jsonl"), encoding="utf-8") as fh:
            n = len([x for x in fh.read().split("\n") if x.strip()])
        self.assertEqual(len(out), n + 1)
        self.assertTrue(out[-1].startswith("SUMMARY total=%d " % n), out[-1])
        self.assertEqual(len(self.lines(ledger)), n)


class LedgerTests(TmpCase):
    def test_intact_ledger_verifies(self):
        ok, bad, reason = audit_ledger.verify(self.make_ledger())
        self.assertTrue(ok, reason)
        self.assertIsNone(bad)

    def test_entry_hash_matches_published_formula(self):
        path = self.make_ledger(2)
        first, second = [json.loads(x) for x in self.lines(path)]
        self.assertEqual(first["prev_hash"], "0" * 64)
        self.assertEqual(second["prev_hash"], first["hash"])
        body = {k: v for k, v in second.items() if k != "hash"}
        blob = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        self.assertEqual(second["hash"], hashlib.sha256(blob).hexdigest())

    def test_clock_is_injectable_and_rfc3339_utc(self):
        first = json.loads(self.lines(self.make_ledger(1))[0])
        self.assertEqual(first["ts"], "2026-01-01T12:00:00Z")
        self.assertEqual(first["seq"], 1)

    def test_append_never_rewrites_existing_lines(self):
        path = self.make_ledger(3)
        with open(path, "rb") as fh:
            before = fh.read()
        audit_ledger.Ledger(path, clock=fixed_clock).append("agent-a", "x", "ALLOW", [])
        with open(path, "rb") as fh:
            after = fh.read()
        self.assertTrue(after.startswith(before))
        self.assertEqual(len(after.split(b"\n")) - 1, 4)

    def test_edit_detected(self):
        path = self.make_ledger()
        lines = self.lines(path)
        lines[1] = lines[1].replace("agent-a", "agent-b")
        self.write_lines(path, lines)
        ok, bad, _ = audit_ledger.verify(path)
        self.assertFalse(ok)
        self.assertEqual(bad, 2)

    def test_delete_detected(self):
        path = self.make_ledger()
        lines = self.lines(path)
        del lines[1]
        self.write_lines(path, lines)
        ok, bad, _ = audit_ledger.verify(path)
        self.assertFalse(ok)
        self.assertEqual(bad, 2)

    def test_reorder_detected(self):
        path = self.make_ledger()
        lines = self.lines(path)
        lines[1], lines[2] = lines[2], lines[1]
        self.write_lines(path, lines)
        ok, bad, _ = audit_ledger.verify(path)
        self.assertFalse(ok)
        self.assertEqual(bad, 2)

    def test_insert_detected(self):
        path = self.make_ledger()
        lines = self.lines(path)
        prev = json.loads(lines[0])["hash"]
        forged = {"seq": 2, "ts": "2026-01-01T12:00:00Z", "actor": "intruder",
                  "action": "send:forged", "decision": "ALLOW", "rule_ids": [],
                  "prev_hash": prev}
        forged["hash"] = audit_ledger.entry_hash(forged)
        lines.insert(1, audit_ledger.canonical(forged))
        self.write_lines(path, lines)
        ok, bad, _ = audit_ledger.verify(path)
        self.assertFalse(ok)
        self.assertEqual(bad, 3)

    def _replace_line(self, path, index, **changes):
        """Rewrite one entry with fresh, correct self-hash so only the named field is wrong."""
        lines = self.lines(path)
        entry = json.loads(lines[index])
        entry.update(changes)
        entry["hash"] = audit_ledger.entry_hash(entry)
        lines[index] = audit_ledger.canonical(entry)
        self.write_lines(path, lines)

    def test_sequence_gap_with_valid_hash_detected(self):
        path = self.make_ledger(2)
        self._replace_line(path, 1, seq=7)
        ok, bad, reason = audit_ledger.verify(path)
        self.assertFalse(ok)
        self.assertEqual(bad, 2)
        self.assertIn("sequence", reason)

    def test_wrong_prev_hash_with_valid_hash_detected(self):
        path = self.make_ledger(3)
        self._replace_line(path, 1, prev_hash="0" * 64)
        ok, bad, reason = audit_ledger.verify(path)
        self.assertFalse(ok)
        self.assertEqual(bad, 2)
        self.assertIn("prev_hash", reason)

    def test_truncate_tail_needs_anchor(self):
        path = self.make_ledger()
        head = json.loads(self.lines(path)[-1])["hash"]
        self.write_lines(path, self.lines(path)[:-1])
        self.assertTrue(audit_ledger.verify(path)[0])
        ok, _, reason = audit_ledger.verify(path, expected_head=head)
        self.assertFalse(ok)
        self.assertIn("anchor", reason)

    def test_partial_line_is_malformed(self):
        path = self.make_ledger()
        with open(path, "rb") as fh:
            data = fh.read()
        with open(path, "wb") as fh:
            fh.write(data[:-20])
        with self.assertRaises(audit_ledger.LedgerError):
            audit_ledger.verify(path)

    def test_full_chain_rewrite_caught_only_by_anchor(self):
        path = self.make_ledger()
        head = json.loads(self.lines(path)[-1])["hash"]
        forged = os.path.join(self.tmp, "forged.jsonl")
        led = audit_ledger.Ledger(forged, clock=fixed_clock)
        for i in range(4):
            led.append("agent-z", "send:m-%d" % i, "ALLOW", [])
        self.assertTrue(audit_ledger.verify(forged)[0])
        self.assertFalse(audit_ledger.verify(forged, expected_head=head)[0])

    def test_cli_exit_codes(self):
        cli = os.path.join(SRC, "audit_ledger.py")
        path = self.make_ledger()
        self.assertEqual(run([cli, "verify", path]).returncode, 0)
        lines = self.lines(path)
        lines[2] = lines[2].replace("ALLOW", "DENY!")
        tampered = os.path.join(self.tmp, "t.jsonl")
        self.write_lines(tampered, lines)
        self.assertEqual(run([cli, "verify", tampered]).returncode, 1)
        self.assertEqual(run([cli, "verify", os.path.join(self.tmp, "absent")]).returncode, 2)
        junk = os.path.join(self.tmp, "junk.jsonl")
        with open(junk, "w") as fh:
            fh.write("not json\n")
        self.assertEqual(run([cli, "verify", junk]).returncode, 2)
        empty = os.path.join(self.tmp, "empty.jsonl")
        open(empty, "w").close()
        self.assertEqual(run([cli, "verify", empty]).returncode, 2)


class ApprovalTests(TmpCase):
    def gate(self):
        led = audit_ledger.Ledger(os.path.join(self.tmp, "l.jsonl"), clock=fixed_clock)
        return policy_gate.Gate(self.rules, led)

    def pending(self, gate, requester="agent-a"):
        action = act("deploy", environment="production", requester=requester)
        d = gate.evaluate(action)
        self.assertEqual(d["outcome"], "PENDING")
        self.assertTrue(d["approval_id"])
        return action, d["approval_id"]

    def test_approval_happy_path_releases_once(self):
        gate = self.gate()
        action, aid = self.pending(gate)
        self.assertTrue(gate.approve(aid, "risk-officer")[0])
        self.assertTrue(gate.release(aid, action)[0])
        self.assertFalse(gate.release(aid, action)[0])

    def test_separation_of_duties(self):
        gate = self.gate()
        action, aid = self.pending(gate, requester="security-lead")
        ok, reason = gate.approve(aid, "security-lead")
        self.assertFalse(ok)
        self.assertIn("separation", reason)
        self.assertFalse(gate.release(aid, action)[0])

    def test_unlisted_approver_refused(self):
        gate = self.gate()
        _, aid = self.pending(gate)
        ok, reason = gate.approve(aid, "some-other-agent")
        self.assertFalse(ok)
        self.assertIn("not an approver", reason)

    def test_unknown_approval_id_refused(self):
        self.assertFalse(self.gate().approve("APR-9999", "risk-officer")[0])

    def test_approval_replay_to_different_action_refused(self):
        gate = self.gate()
        action, aid = self.pending(gate)
        gate.approve(aid, "risk-officer")
        other = act("deploy", environment="production", id="t-2")
        ok, reason = gate.release(aid, other)
        self.assertFalse(ok)
        self.assertIn("different action", reason)
        self.assertTrue(gate.release(aid, action)[0])

    def test_release_requires_approval_first(self):
        gate = self.gate()
        action, aid = self.pending(gate)
        self.assertFalse(gate.release(aid, action)[0])

    def test_every_decision_and_approval_event_is_logged(self):
        gate = self.gate()
        action, aid = self.pending(gate)
        gate.evaluate(act("tool_call", tool="search_docs", id="t-3"))
        gate.approve(aid, "risk-officer")
        gate.release(aid, action)
        path = os.path.join(self.tmp, "l.jsonl")
        entries = [json.loads(x) for x in self.lines(path)]
        self.assertEqual([e["decision"] for e in entries],
                         ["PENDING", "ALLOW", "APPROVED", "RELEASED"])
        self.assertEqual(entries[0]["rule_ids"], ["R-DEPLOY-004"])
        self.assertTrue(audit_ledger.verify(path)[0])


class CiGateTests(TmpCase):
    def ci(self, repo):
        ledger = os.path.join(self.tmp, "ci_ledger.jsonl")
        return run([os.path.join(repo, "src", "ci_gate.py"), "--ledger", ledger])

    def edit(self, path, fn):
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        new = fn(text)
        self.assertNotEqual(text, new, "edit changed nothing")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(new)

    def test_ci_gate_green_on_clean_copy(self):
        res = self.ci(copy_repo(self.tmp))
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("CI GATE: GREEN", res.stdout)

    def test_ci_gate_fails_when_rule_removed_from_matrix(self):
        repo = copy_repo(self.tmp)
        self.edit(os.path.join(repo, "CONTROLS_MATRIX.md"),
                  lambda t: "\n".join(l for l in t.split("\n") if "R-PII-001" not in l))
        res = self.ci(repo)
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("R-PII-001", res.stdout)

    def test_ci_gate_fails_when_matrix_names_missing_test(self):
        repo = copy_repo(self.tmp)
        self.edit(os.path.join(repo, "CONTROLS_MATRIX.md"),
                  lambda t: t.replace("test_unlisted_tool_denied", "test_does_not_exist", 1))
        self.assertEqual(self.ci(repo).returncode, 1)

    def test_ci_gate_fails_when_ticket_missing(self):
        repo = copy_repo(self.tmp)
        self.edit(os.path.join(repo, "RISK_REGISTER.md"),
                  lambda t: t.replace("R-RAG-006", "R-REMOVED"))
        res = self.ci(repo)
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("R-RAG-006", res.stdout)

    def test_ci_gate_fails_on_wrong_expectation(self):
        repo = copy_repo(self.tmp)
        self.edit(os.path.join(repo, "examples", "actions.jsonl"),
                  lambda t: t.replace('"decision":"DENY"', '"decision":"ALLOW"', 1))
        self.assertEqual(self.ci(repo).returncode, 1)

    def test_ci_gate_fails_on_malformed_rules(self):
        repo = copy_repo(self.tmp)
        with open(os.path.join(repo, "policies", "rules.yaml"), "w") as fh:
            fh.write("{ broken")
        self.assertEqual(self.ci(repo).returncode, 2)

    def test_ci_gate_fails_when_a_rule_is_never_exercised(self):
        repo = copy_repo(self.tmp)
        path = os.path.join(repo, "examples", "actions.jsonl")
        self.edit(path, lambda t: "\n".join(
            l for l in t.split("\n") if "R-LABEL-007" not in l))
        res = self.ci(repo)
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("R-LABEL-007", res.stdout)

    def test_ci_gate_fails_when_threat_model_missing(self):
        repo = copy_repo(self.tmp, skip=("THREAT_MODEL.md",))
        res = self.ci(repo)
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("THREAT_MODEL.md", res.stdout)

    def test_ci_gate_fails_when_threat_names_unknown_control(self):
        repo = copy_repo(self.tmp)
        self.edit(os.path.join(repo, "THREAT_MODEL.md"),
                  lambda t: t.replace("| R-TOOL-003 |", "| R-NOPE-999 |", 1))
        res = self.ci(repo)
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("R-NOPE-999", res.stdout)

    def test_ci_gate_fails_when_threat_names_unknown_ticket(self):
        repo = copy_repo(self.tmp)
        self.edit(os.path.join(repo, "THREAT_MODEL.md"),
                  lambda t: t.replace("| GRC-101 |", "| GRC-999 |", 1))
        res = self.ci(repo)
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("GRC-999", res.stdout)

    def test_ci_gate_fails_when_threat_names_missing_test(self):
        repo = copy_repo(self.tmp)
        self.edit(os.path.join(repo, "THREAT_MODEL.md"),
                  lambda t: t.replace("`test_unlisted_tool_denied`", "`test_ghost_test`", 1))
        res = self.ci(repo)
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("test_ghost_test", res.stdout)

    def test_ci_gate_fails_when_rule_has_no_threat_row(self):
        repo = copy_repo(self.tmp)
        self.edit(os.path.join(repo, "THREAT_MODEL.md"), lambda t: "\n".join(
            l for l in t.split("\n") if not (l.startswith("| T-") and "R-TOOL-003" in l)))
        res = self.ci(repo)
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("R-TOOL-003", res.stdout)

    def threat_edit(self, old, new, needle):
        repo = copy_repo(self.tmp)
        self.edit(os.path.join(repo, "THREAT_MODEL.md"), lambda t: t.replace(old, new, 1))
        res = self.ci(repo)
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn(needle, res.stdout)

    def test_ci_gate_fails_when_threat_ticket_and_tests_swapped(self):
        self.threat_edit(
            "| GRC-101 | `test_unlisted_tool_denied`, `test_allowlisted_tool_allowed` |",
            "| GRC-102 | `test_unapproved_rag_source_denied`, `test_approved_rag_source_allowed` |",
            "T-01")

    def test_ci_gate_fails_when_threat_ticket_does_not_name_control(self):
        self.threat_edit("| GRC-101 |", "| GRC-102 |", "T-01")

    def test_ci_gate_fails_when_threat_test_belongs_to_another_control(self):
        self.threat_edit("`test_unlisted_tool_denied`, `test_allowlisted_tool_allowed`",
                         "`test_unapproved_rag_source_denied`", "test_unapproved_rag_source_denied")

    def test_ci_gate_fails_when_threat_row_has_no_test(self):
        self.threat_edit("`test_spend_over_limit_pending`, `test_spend_at_limit_allowed`, "
                         "`test_spend_under_limit_allowed`", "none", "T-04")

    def test_ci_gate_fails_when_threat_table_line_is_not_a_threat_row(self):
        self.threat_edit("\n\n## Not covered",
                         "\n| X-14 Stray | B1 | none | R-TOOL-003 | GRC-101 | `test_unlisted_tool_denied` | x |\n\n## Not covered",
                         "X-14")

    def test_ci_gate_fails_when_threat_row_has_no_leading_pipe(self):
        self.threat_edit("\n\n## Not covered",
                         "\nT-14 Dropped | B1 | none | R-TOOL-003 | GRC-101 | `test_unlisted_tool_denied` | x |\n\n## Not covered",
                         "T-14")

    def test_ci_gate_fails_when_any_matrix_row_names_missing_test(self):
        repo = copy_repo(self.tmp)
        self.edit(os.path.join(repo, "CONTROLS_MATRIX.md"),
                  lambda t: t.replace("test_sequence_gap_with_valid_hash_detected", "test_sequence_gap_typo", 1))
        res = self.ci(repo)
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("test_sequence_gap_typo", res.stdout)

    def test_ci_gate_ledger_is_intact_after_run(self):
        repo = copy_repo(self.tmp)
        self.assertEqual(self.ci(repo).returncode, 0)
        ledger = os.path.join(self.tmp, "ci_ledger.jsonl")
        self.assertTrue(audit_ledger.verify(ledger)[0])


class ExportControlsTests(TmpCase):
    def export(self, repo, *args):
        return run([os.path.join(repo, "src", "export_controls.py"), "--root", repo] + list(args))

    def test_committed_controls_json_is_current(self):
        res = self.export(ROOT, "--check")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_export_has_every_matrix_row_and_test_names(self):
        repo = copy_repo(self.tmp, skip=("controls.json",))
        self.assertEqual(self.export(repo).returncode, 0)
        with open(os.path.join(repo, "controls.json"), encoding="utf-8") as fh:
            rows = json.load(fh)["controls"]
        by_id = {r["control"]: r for r in rows}
        self.assertIn("R-PII-001", by_id)
        self.assertIn("test_pii_email_blocked", by_id["R-PII-001"]["tests"])
        self.assertEqual(by_id["Incident process"]["tests"], [])

    def test_export_is_deterministic(self):
        repo = copy_repo(self.tmp)
        self.export(repo)
        with open(os.path.join(repo, "controls.json"), "rb") as fh:
            first = fh.read()
        self.export(repo)
        with open(os.path.join(repo, "controls.json"), "rb") as fh:
            self.assertEqual(first, fh.read())
        self.assertTrue(first.endswith(b"}\n"))

    def test_check_fails_when_json_edited_by_hand(self):
        repo = copy_repo(self.tmp)
        path = os.path.join(repo, "controls.json")
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text.replace("R-PII-001", "R-PII-002", 1))
        res = self.export(repo, "--check")
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)

    def test_check_fails_when_matrix_changes_without_regenerating(self):
        repo = copy_repo(self.tmp)
        path = os.path.join(repo, "CONTROLS_MATRIX.md")
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text.replace("| MEASURE 2.7 |", "| MEASURE 2.4 |", 1))
        res = self.export(repo, "--check")
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)

    def test_check_fails_when_json_missing(self):
        repo = copy_repo(self.tmp, skip=("controls.json",))
        self.assertEqual(self.export(repo, "--check").returncode, 1)


class HostileInputTests(TmpCase):
    def good_rules(self):
        with open(RULES_PATH, encoding="utf-8") as fh:
            return json.load(fh)

    def test_nan_amount_denied(self):
        d = self.decide(act("spend", amount_usd=float("nan")))
        self.assertEqual(d["outcome"], "DENY")
        self.assertEqual(d["rule_ids"], ["FAIL-CLOSED"])

    def test_nan_amount_read_from_json_text_denied(self):
        action = json.loads('{"id":"n-1","type":"spend","requester":"agent-a","amount_usd":NaN}')
        self.assertEqual(self.decide(action)["outcome"], "DENY")

    def test_rules_version_true_rejected(self):
        broken = self.good_rules()
        broken["version"] = True
        with self.assertRaises(policy_gate.RulesError):
            policy_gate.validate_rules(broken)

    def test_gt_rule_with_non_finite_limit_rejected(self):
        for bad in (float("nan"), float("inf")):
            broken = self.good_rules()
            for rule in broken["rules"]:
                if rule["match"]["op"] == "gt":
                    rule["match"]["value"] = bad
            with self.assertRaises(policy_gate.RulesError):
                policy_gate.validate_rules(broken)

    def test_unhashable_approval_id_refused(self):
        led = audit_ledger.Ledger(os.path.join(self.tmp, "l.jsonl"), clock=fixed_clock)
        gate = policy_gate.Gate(self.rules, led)
        self.assertFalse(gate.approve(["APR-1"], "risk-officer")[0])
        self.assertFalse(gate.release({"id": 1}, act("deploy", environment="production"))[0])

    def test_release_with_non_object_action_refused(self):
        led = audit_ledger.Ledger(os.path.join(self.tmp, "l.jsonl"), clock=fixed_clock)
        gate = policy_gate.Gate(self.rules, led)
        action = act("deploy", environment="production")
        aid = gate.evaluate(action)["approval_id"]
        self.assertTrue(gate.approve(aid, "risk-officer")[0])
        self.assertFalse(gate.release(aid, ["not", "an", "object"])[0])
        self.assertTrue(gate.release(aid, action)[0])

    def test_ledger_path_that_is_a_directory_raises_ledger_error(self):
        with self.assertRaises(audit_ledger.LedgerError):
            audit_ledger.Ledger(self.tmp, clock=fixed_clock).append("a", "b", "ALLOW", [])

    def test_cli_exits_2_when_ledger_path_is_a_directory(self):
        res = run([os.path.join(SRC, "policy_gate.py"), "evaluate",
                   os.path.join(ROOT, "examples", "actions.jsonl"), "--ledger", self.tmp])
        self.assertEqual(res.returncode, 2, res.stdout + res.stderr)
        self.assertNotIn("Traceback", res.stderr)

    def test_verify_path_with_nul_byte_raises_ledger_error(self):
        with self.assertRaises(audit_ledger.LedgerError):
            audit_ledger.verify("ledger\0.jsonl")

    def test_append_path_with_nul_byte_raises_ledger_error(self):
        with self.assertRaises(audit_ledger.LedgerError):
            audit_ledger.Ledger("ledger\0.jsonl", clock=fixed_clock).append("a", "b", "ALLOW", [])

    def test_actions_file_nested_too_deep_exits_2(self):
        path = os.path.join(self.tmp, "deep.jsonl")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("[" * 200000 + "]" * 200000 + "\n")
        res = run([os.path.join(SRC, "policy_gate.py"), "evaluate", path,
                   "--ledger", os.path.join(self.tmp, "l.jsonl")])
        self.assertEqual(res.returncode, 2, res.stdout + res.stderr)
        self.assertNotIn("Traceback", res.stderr)

    def test_empty_actions_file_exits_2(self):
        path = os.path.join(self.tmp, "none.jsonl")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n\n")
        res = run([os.path.join(SRC, "policy_gate.py"), "evaluate", path,
                   "--ledger", os.path.join(self.tmp, "l.jsonl")])
        self.assertEqual(res.returncode, 2)

    def test_duplicate_action_ids_get_separate_approvals(self):
        led = audit_ledger.Ledger(os.path.join(self.tmp, "l.jsonl"), clock=fixed_clock)
        gate = policy_gate.Gate(self.rules, led)
        first = gate.evaluate(act("deploy", environment="production"))
        second = gate.evaluate(act("deploy", environment="production"))
        self.assertNotEqual(first["approval_id"], second["approval_id"])


class ReadmeDriftTests(TmpCase):
    """Every number the README prints must match what the tools print now."""

    def readme(self):
        with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as fh:
            return fh.read()

    def example_count(self):
        with open(os.path.join(ROOT, "examples", "actions.jsonl"), encoding="utf-8") as fh:
            return len([x for x in fh.read().split("\n") if x.strip()])

    def test_test_count_matches(self):
        found = re.findall(r"Ran (\d+) tests", self.readme())
        self.assertEqual(len(found), 1)
        suite = unittest.defaultTestLoader.discover(os.path.join(ROOT, "tests"))
        self.assertEqual(int(found[0]), suite.countTestCases())

    def test_mutant_counts_match(self):
        sys.path.insert(0, os.path.join(ROOT, "tests"))
        import mutants
        text = self.readme()
        total = len(mutants.MUTANTS)
        self.assertEqual(re.findall(r"mutants (\d+)/(\d+) killed", text), [(str(total), str(total))])
        self.assertIn("in %d named ways" % total, text)
        self.assertIn("All %d mutants are now killed" % total, text)
        self.assertEqual(text.count("  killed   "), total)

    def test_policy_gate_block_matches_real_output(self):
        res = run([os.path.join(SRC, "policy_gate.py"), "evaluate",
                   os.path.join(ROOT, "examples", "actions.jsonl"),
                   "--ledger", os.path.join(self.tmp, "l.jsonl")])
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        text = self.readme()
        for line in res.stdout.rstrip("\n").split("\n"):
            self.assertIn("\n" + line + "\n", text, "README is missing or has a stale line: " + line)

    def test_ci_gate_lines_match_real_output(self):
        res = run([os.path.join(SRC, "ci_gate.py"), "--ledger", os.path.join(self.tmp, "l.jsonl")])
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        lines = res.stdout.rstrip("\n").split("\n")
        self.assertGreaterEqual(len(lines), 6)
        text = self.readme()
        for line in lines:
            self.assertIn("\n" + line + "\n", text, "README is missing or has a stale line: " + line)

    def test_rule_and_example_counts_match(self):
        text = self.readme()
        self.assertIn("The %d examples" % self.example_count(), text)
        self.assertEqual(len(self.rules["rules"]), 7)
        self.assertIn("Seven written rules", text)
        self.assertIn("The seven rules", text)


if __name__ == "__main__":
    unittest.main()
