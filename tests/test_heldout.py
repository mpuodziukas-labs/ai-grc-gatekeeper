"""Structure tests for the held-out set and unit tests for its scorer.

The real case set is only read here, never scored: it is scored once, by heldout.py.
The scorer itself is tested on tiny sets built in this file.
"""
import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "src"))

import heldout  # noqa: E402
from policy_gate import load_rules  # noqa: E402

HELD = os.path.join(ROOT, "heldout")


def read_cases():
    with open(os.path.join(HELD, "actions.jsonl"), encoding="utf-8") as fh:
        actions = [json.loads(x) for x in fh.read().split("\n") if x.strip()]
    with open(os.path.join(HELD, "labels.json"), encoding="utf-8") as fh:
        labels = json.load(fh)
    return actions, labels


class CaseSetShape(unittest.TestCase):
    def test_size_and_mix(self):
        actions, labels = read_cases()
        self.assertTrue(15 <= len(actions) <= 20, len(actions))
        self.assertEqual(set(labels.values()), {"ALLOW", "BLOCK"})

    def test_ids_unique_and_labelled(self):
        actions, labels = read_cases()
        ids = [a["id"] for a in actions]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(set(ids), set(labels))

    def test_no_expect_field_so_cases_cannot_be_tuned_into_the_gate_examples(self):
        actions, _ = read_cases()
        self.assertFalse([a["id"] for a in actions if "expect" in a])

    def test_no_overlap_with_the_tuned_examples(self):
        actions, _ = read_cases()
        with open(os.path.join(ROOT, "examples", "actions.jsonl"), encoding="utf-8") as fh:
            tuned = [json.loads(x) for x in fh.read().split("\n") if x.strip()]
        strip = lambda a: {k: v for k, v in a.items() if k not in ("id", "expect", "requester")}
        seen = [strip(a) for a in tuned]
        self.assertFalse([a["id"] for a in actions if strip(a) in seen])


class ScorerBehaviour(unittest.TestCase):
    rules = None

    @classmethod
    def setUpClass(cls):
        cls.rules = load_rules(os.path.join(ROOT, "policies", "rules.yaml"))

    def act(self, aid, **kw):
        base = {"id": aid, "type": "tool_call", "requester": "r"}
        base.update(kw)
        return base

    def test_counts_match_and_miss(self):
        actions = [self.act("x1", tool="draft_reply"), self.act("x2", tool="nope"), self.act("x3", tool="nope")]
        labels = {"x1": "ALLOW", "x2": "BLOCK", "x3": "ALLOW"}
        res = heldout.score(self.rules, actions, labels)
        self.assertEqual((res["k"], res["n"]), (2, 3))
        self.assertEqual((res["caught"], res["defective"]), (1, 1))
        self.assertEqual((res["passed"], res["sound"]), (1, 2))
        self.assertEqual([r["id"] for r in res["rows"] if not r["match"]], ["x3"])

    def test_pending_and_fail_closed_count_as_block(self):
        actions = [{"id": "p1", "type": "deploy", "requester": "r", "environment": "production"},
                   {"id": "p2", "type": "bogus", "requester": "r"}]
        res = heldout.score(self.rules, actions, {"p1": "BLOCK", "p2": "BLOCK"})
        self.assertEqual(res["caught"], 2)

    def test_missing_label_is_an_error_not_a_pass(self):
        with self.assertRaises(heldout.CaseSetError):
            heldout.score(self.rules, [self.act("x1", tool="draft_reply")], {})

    def test_empty_set_is_an_error(self):
        with self.assertRaises(heldout.CaseSetError):
            heldout.score(self.rules, [], {})

    def test_bad_label_value_is_an_error(self):
        with self.assertRaises(heldout.CaseSetError):
            heldout.score(self.rules, [self.act("x1", tool="draft_reply")], {"x1": "MAYBE"})


if __name__ == "__main__":
    unittest.main()
