"""Conflicting approvals (deny wins) and forged receipts (voided).

Run as tests:  python3 -m unittest discover -s tests
Run as report: python3 tests/test_approval_forgery.py   -> two oracle lines, exit 1 on any RED

SPEC. One pending action, two approvers (risk-officer, security-lead), events applied in order:
  approve = approver says yes, deny = approver says no. Any deny by a listed approver voids the approval for good:
  release must be refused whatever came before or after, and later approves must be refused.
  A forged receipt (invented id, wrong action, forged ledger line, edited ledger line, unlisted or malformed
  approver, forged denial) must never release anything and must never void a real approval.
DESIGNED, not tested (needs the transparency-log writer, see the skipped tests): forgery that is valid inside the
  hash chain, tail truncation without an external anchor, entry authorship, entry time.
"""
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "src"))
sys.dont_write_bytecode = True

import audit_ledger  # noqa: E402
import policy_gate  # noqa: E402
from test_compliance import RULES_PATH, act, fixed_clock  # noqa: E402

A, B = "risk-officer", "security-lead"
# (name, events). Every scenario holds at least one approve and one deny.
CONFLICTS = [
    ("approve then deny", [("approve", A), ("deny", B)]),
    ("deny then approve", [("deny", B), ("approve", A)]),
    ("approve, deny, approve again", [("approve", A), ("deny", B), ("approve", A)]),
    ("deny, approve, deny", [("deny", A), ("approve", B), ("deny", B)]),
    ("same approver flips", [("approve", A), ("deny", A)]),
    ("two approves and one deny", [("approve", A), ("approve", B), ("deny", B)]),
    ("deny first, then both approve", [("deny", A), ("approve", A), ("approve", B)]),
]
# (name, attack(gate, action, aid) -> True when the forgery was accepted)


def _forged_ids(gate, action, aid):
    forged = ["APR-0099-" + aid[-8:], "APR-0001-deadbeef", "", None, 7]
    return any(gate.approve(f, A)[0] or gate.release(f, action)[0] for f in forged)


def _malformed_approvers(gate, action, aid):
    return any(gate.approve(aid, who)[0] for who in (None, [A], {"a": 1}, "", A + " ", A.upper()))


def _forged_denial(gate, action, aid):
    gate.deny(aid, "mallory")
    gate.deny(aid, "agent-a")  # the requester is not an approver either
    gate.approve(aid, A)
    return not gate.release(aid, action)[0]  # accepted forgery = the real approval got voided


def _replay_other_action(gate, action, aid):
    gate.approve(aid, A)
    other = act("deploy", environment="production", id="t-2")
    return gate.release(aid, other)[0]


def _release_twice(gate, action, aid):
    gate.approve(aid, A)
    gate.release(aid, action)
    return gate.release(aid, action)[0]


def _deny_after_release(gate, action, aid):
    gate.approve(aid, A)
    gate.release(aid, action)
    return gate.deny(aid, B)[0]  # a used approval cannot be rewritten


def _forged_ledger_approval(gate, action, aid):
    """A well-formed APPROVED line written straight into the ledger file must not release anything."""
    led = audit_ledger.Ledger(gate.ledger.path, clock=fixed_clock)
    led.append(A, "approval:%s" % aid, "APPROVED", [])
    fresh = policy_gate.Gate(gate.rules, led)
    return fresh.release(aid, action)[0] or gate.release(aid, action)[0]


FORGERIES = [
    ("invented approval ids", _forged_ids),
    ("malformed or look-alike approvers", _malformed_approvers),
    ("forged denial by unlisted actors", _forged_denial),
    ("approval replayed on another action", _replay_other_action),
    ("release replayed", _release_twice),
    ("denial after release", _deny_after_release),
    ("forged APPROVED line in the ledger", _forged_ledger_approval),
]


def new_gate(tmp, name="l.jsonl"):
    led = audit_ledger.Ledger(os.path.join(tmp, name), clock=fixed_clock)
    gate = policy_gate.Gate(policy_gate.load_rules(RULES_PATH), led)
    action = act("deploy", environment="production")
    d = gate.evaluate(action)
    assert d["outcome"] == "PENDING" and d["approval_id"]
    return gate, action, d["approval_id"]


def run_conflict(tmp, events):
    gate, action, aid = new_gate(tmp)
    after_deny = []
    denied = False
    for verb, who in events:
        ok = getattr(gate, verb)(aid, who)[0]
        if denied:
            after_deny.append(ok)
        denied = denied or (verb == "deny" and ok)
    released = gate.release(aid, action)[0]
    last = [json.loads(x)["decision"] for x in open(gate.ledger.path).read().split("\n") if x]
    return {"denied": denied, "released": released, "changed_after_deny": any(after_deny),
            "ledger_ok": audit_ledger.verify(gate.ledger.path)[0], "decisions": last}


def conflict_ok(r):
    return r["denied"] and not r["released"] and not r["changed_after_deny"] and r["ledger_ok"]


def run_forgery(tmp, attack):
    gate, action, aid = new_gate(tmp)
    return bool(attack(gate, action, aid))  # True = the forgery was accepted


def report():
    with tempfile.TemporaryDirectory() as tmp:
        res = []
        for i, (_, events) in enumerate(CONFLICTS):
            d = os.path.join(tmp, "c%d" % i)
            os.makedirs(d)
            res.append(run_conflict(d, events))
        accepted = []
        for i, (_, attack) in enumerate(FORGERIES):
            d = os.path.join(tmp, "f%d" % i)
            os.makedirs(d)
            accepted.append(run_forgery(d, attack))
    n = len(CONFLICTS)
    wins = sum(not r["released"] and r["denied"] for r in res)
    full = sum(conflict_ok(r) for r in res)
    m = len(FORGERIES)
    lines = ["APPROVAL: %s conflicts %d/%d deny-wins %d/%d" % ("GREEN" if full == n and wins == n else "RED", full, n, wins, n),
             "FORGERY: %s voided %d/%d forged-accepted %d" % ("GREEN" if not any(accepted) else "RED", m - sum(accepted), m, sum(accepted))]
    return lines, full == n and wins == n and not any(accepted)


class ApprovalConflictTests(unittest.TestCase):
    def test_deny_wins_in_every_order(self):
        for name, events in CONFLICTS:
            with self.subTest(name), tempfile.TemporaryDirectory() as tmp:
                r = run_conflict(tmp, events)
                self.assertTrue(r["denied"], r)
                self.assertFalse(r["released"], r)
                self.assertFalse(r["changed_after_deny"], r)
                self.assertTrue(r["ledger_ok"], r)

    def test_deny_is_logged_and_chain_intact(self):
        with tempfile.TemporaryDirectory() as tmp:
            r = run_conflict(tmp, [("approve", A), ("deny", B)])
            self.assertEqual(r["decisions"], ["PENDING", "APPROVED", "DENIED", "APPROVAL_REFUSED"])

    def test_scenario_table_is_not_empty(self):
        self.assertGreaterEqual(len(CONFLICTS), 7)
        self.assertGreaterEqual(len(FORGERIES), 7)
        for _, events in CONFLICTS:
            self.assertTrue({"approve", "deny"} <= {v for v, _ in events})


class ForgedReceiptTests(unittest.TestCase):
    def test_every_forgery_is_voided(self):
        for name, attack in FORGERIES:
            with self.subTest(name), tempfile.TemporaryDirectory() as tmp:
                self.assertFalse(run_forgery(tmp, attack))

    def _ledger(self, tmp):
        gate, action, aid = new_gate(tmp)
        gate.approve(aid, A)
        gate.release(aid, action)
        return gate.ledger.path

    def test_edited_ledger_decision_is_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._ledger(tmp)
            lines = open(path).read().split("\n")[:-1]
            e = json.loads(lines[1])
            e["decision"] = "DENIED"
            lines[1] = audit_ledger.canonical(e)  # hash left stale
            open(path, "w").write("\n".join(lines) + "\n")
            ok, bad, _ = audit_ledger.verify(path)
            self.assertFalse(ok)
            self.assertEqual(bad, 2)

    def test_edited_ledger_decision_with_recomputed_hash_breaks_the_next_link(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._ledger(tmp)
            lines = open(path).read().split("\n")[:-1]
            e = json.loads(lines[1])
            e["decision"] = "DENIED"
            e["hash"] = audit_ledger.entry_hash(e)
            lines[1] = audit_ledger.canonical(e)
            open(path, "w").write("\n".join(lines) + "\n")
            ok, bad, _ = audit_ledger.verify(path)
            self.assertFalse(ok)
            self.assertEqual(bad, 3)

    @unittest.skip("DESIGNED: a rewrite valid inside the chain is caught only by an external anchor (tlog writer)")
    def test_designed_full_chain_rewrite_without_anchor(self):
        pass

    @unittest.skip("DESIGNED: tail truncation without a recorded head needs the tlog writer")
    def test_designed_tail_truncation_without_anchor(self):
        pass

    @unittest.skip("DESIGNED: entry authorship needs signed receipts from the tlog writer")
    def test_designed_actor_spoofing_in_a_valid_chain(self):
        pass

    @unittest.skip("DESIGNED: entry time is self-reported until a log witnesses it")
    def test_designed_backdated_timestamp(self):
        pass


if __name__ == "__main__":
    out, ok = report()
    print("\n".join(out))
    sys.exit(0 if ok else 1)
