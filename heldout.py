#!/usr/bin/env python3
"""Score the policy gate once over heldout/actions.jsonl against heldout/labels.json.

Label ALLOW = the action is sound and should pass. Label BLOCK = the action is
defective and should be stopped (DENY or held for a human, PENDING). Labels are
the author's judgement of the written rule titles, set before the gate ran on them.

Exit 0 after reporting, whatever the score: a weak result is reported as it came.
Exit 2 only when the case set is malformed.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "src"))
from policy_gate import evaluate_action, load_rules  # noqa: E402


class CaseSetError(Exception):
    pass


def score(rules, actions, labels):
    if not actions:
        raise CaseSetError("no held-out actions")
    rows = []
    for action in actions:
        aid = action.get("id") if isinstance(action, dict) else None
        label = labels.get(aid)
        if label not in ("ALLOW", "BLOCK"):
            raise CaseSetError("missing or bad label for %s" % aid)
        d = evaluate_action(rules, action)
        got = "ALLOW" if d["outcome"] == "ALLOW" else "BLOCK"
        rows.append({"id": aid, "label": label, "got": got, "outcome": d["outcome"],
                     "rules": d["rule_ids"], "match": got == label})
    bl = [r for r in rows if r["label"] == "BLOCK"]
    al = [r for r in rows if r["label"] == "ALLOW"]
    return {"rows": rows, "k": sum(r["match"] for r in rows), "n": len(rows),
            "caught": sum(r["match"] for r in bl), "defective": len(bl),
            "passed": sum(r["match"] for r in al), "sound": len(al)}


def main():
    held = os.path.join(HERE, "heldout")
    try:
        rules = load_rules(os.path.join(HERE, "policies", "rules.yaml"))
        with open(os.path.join(held, "actions.jsonl"), encoding="utf-8") as fh:
            actions = [json.loads(x) for x in fh.read().split("\n") if x.strip()]
        with open(os.path.join(held, "labels.json"), encoding="utf-8") as fh:
            labels = json.load(fh)
        res = score(rules, actions, labels)
    except (OSError, ValueError, CaseSetError) as exc:
        print("ERROR " + str(exc))
        return 2
    print("| case | label | got | outcome | rules | match |")
    print("|---|---|---|---|---|---|")
    for r in res["rows"]:
        print("| %s | %s | %s | %s | %s | %s |" % (r["id"], r["label"], r["got"], r["outcome"],
                                                  ",".join(r["rules"]) or "-", "yes" if r["match"] else "NO"))
    print("defective caught %d/%d, sound passed %d/%d" % (res["caught"], res["defective"], res["passed"], res["sound"]))
    print("held-out: %d/%d match" % (res["k"], res["n"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
