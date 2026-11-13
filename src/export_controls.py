"""Derive controls.json from the mapping table in CONTROLS_MATRIX.md.

The markdown is the one source of truth. controls.json is derived for machines.
Without flags it writes controls.json. With --check it writes nothing and exits 1
when the file on disk differs from a fresh derivation (or is missing).

Exit: 0 written or current, 1 drift, 2 the matrix is unreadable or has no rows.
Usage: python3 src/export_controls.py [--root DIR] [--check]
"""
import argparse
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def table_cells(line):
    return [c.strip() for c in line.strip().strip("|").split("|")]


def parse_matrix(text):
    """Return the mapping table rows as dicts keyed by a slug of the header cell."""
    section = text.split("## Mapping", 1)[-1].split("\n## ", 1)[0]
    lines = [l for l in section.split("\n") if l.lstrip().startswith("|")]
    if len(lines) < 3:
        return []
    keys = [re.sub(r"[^a-z0-9]+", "_", c.lower()).strip("_") for c in table_cells(lines[0])]
    rows = []
    for line in lines[2:]:
        row = dict(zip(keys, table_cells(line)))
        row["tests"] = re.findall(r"test_[a-z0-9_]+", row.pop("test", ""))
        rows.append(row)
    return rows


def derive(root):
    with open(os.path.join(root, "CONTROLS_MATRIX.md"), encoding="utf-8") as fh:
        rows = parse_matrix(fh.read())
    if not rows:
        raise ValueError("no mapping rows found in CONTROLS_MATRIX.md")
    return json.dumps({"controls": rows}, indent=2, sort_keys=True) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(prog="export_controls.py")
    parser.add_argument("--root", default=os.path.dirname(HERE))
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    path = os.path.join(args.root, "controls.json")
    try:
        fresh = derive(args.root)
    except (OSError, ValueError) as exc:
        print("EXPORT: INPUT ERROR: %s" % exc)
        return 2
    if args.check:
        try:
            with open(path, encoding="utf-8") as fh:
                current = fh.read()
        except OSError:
            current = None
        if current != fresh:
            print("EXPORT: DRIFT: controls.json differs from CONTROLS_MATRIX.md, run src/export_controls.py")
            return 1
        print("EXPORT: controls.json matches CONTROLS_MATRIX.md")
        return 0
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(fresh)
    print("EXPORT: wrote controls.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
