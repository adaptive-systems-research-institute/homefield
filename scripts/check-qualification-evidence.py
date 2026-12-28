#!/usr/bin/env python3
"""Audit the qualification case inventory and resolve local evidence receipts."""

import argparse
import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STATES = {"local replay", "observed", "documented", "proposed", "blocked"}


def section(document, heading):
    content = document.split(f"\n## {heading}\n", 1)[1]
    return content.split("\n## ", 1)[0]


def same_cases(label, table, source):
    if sorted(table) != sorted(source) or len(set(table)) != len(table):
        raise ValueError(f"{label}: coverage table and case inventory differ")
    return sorted(source)


def inventory():
    spec = ROOT / ".adf-spec"
    pin = (ROOT / "adf-spec.toml").read_text()
    identity = dict(re.findall(r'^(version|commit) = "([^"]+)"$', pin, re.M))
    if (spec / "VERSION").read_text().strip() != identity["version"]:
        raise ValueError("Fetched specification version differs from adf-spec.toml")
    conformance = spec / "spec/conformance"
    readme = (conformance / "README.md").read_text()
    coverage = (ROOT / "docs/tasks/coverage.md").read_text()
    published = same_cases(
        "Published decisions",
        re.findall(r"^\| \[[^\]]+\]\([^\n]+/core/([\w-]+)\.yaml\)",
                   section(coverage, "First cases"), re.M),
        [path.stem for path in (conformance / "core").glob("*.yaml")],
    )
    same_cases("Published vector list", published,
               re.findall(r"^\| \[[^\]]+\]\(core/([\w-]+)\.yaml\)", readme, re.M))
    answers = same_cases(
        "Known answers", re.findall(r"^\| `([\w-]+)` \|", section(coverage, "Known answers"), re.M),
        re.findall(r"^- name: ([\w-]+)$", (conformance / "hashes.yaml").read_text(), re.M),
    )
    tsv = (ROOT / "tests/fixtures/core-coverage.tsv").read_text()
    local = same_cases("Homefield groups",
                       re.findall(r"^\| (H\d+) \|", section(coverage, "Homefield tests"), re.M),
                       re.findall(r"^(H\d+)\t\w", tsv, re.M))
    unvectored = section(readme, "Cases with no vector yet")
    core = (spec / "spec/core.md").read_text()
    unreadable = re.findall(r"^(B\d+)\t\w", tsv, re.M)
    for label, rows, count in (
        ("unvectored cases", unvectored, len(local)),
        ("B.6 in the pin", core.split("\n## Appendix C.", 1)[0].split("\n### B.6 ", 1)[1], len(unreadable)),
        ("B.6 in coverage", section(coverage, "Unreadable inputs"), len(unreadable)),
    ):
        if len(re.findall(r"^\|", rows, re.M)) != count + 2:
            raise ValueError(f"{label}: table row count differs from test inventory")
    later = re.findall(r"^\| (L\d+) \|", section(coverage, "Conformance matrix"), re.M)
    if later != [f"L{item}" for item in range(1, 13)]:
        raise ValueError("Coverage table must list L1 through L12 once and in order")
    if "tool-definition" not in answers:
        raise ValueError("Missing L10 known answer")
    return {"pin": identity, "published_decisions": published,
            "core_known_answers": [answer for answer in answers if answer != "tool-definition"],
            "l10_known_answer": "tool-definition", "homefield_groups": local,
            "unreadable_inputs": unreadable, "later_items": later}


def receipt_problem(directory, receipt):
    path = (directory / receipt["path"]).resolve()
    if not path.is_relative_to(directory):
        raise ValueError("Receipt must resolve under the index directory")
    if not re.fullmatch(r"[0-9a-f]{64}", receipt["sha256"]):
        raise ValueError("Receipt requires a lowercase SHA-256 digest")
    if path.exists() and not path.is_file():
        raise ValueError("Receipt path must be a regular file")
    try:
        with path.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
    except FileNotFoundError:
        return "missing"
    if digest != receipt["sha256"]:
        return "changed"
    return None


def verify(path, audited):
    data = json.loads(path.read_text())
    if data["schema_version"] != 1 or data["inventory"] != audited:
        raise ValueError("Index schema or case inventory differs from the audited checkout")
    if not data["claims"]:
        raise ValueError("Index must contain claims")
    for name, claim in data["claims"].items():
        if not claim["sources"]:
            raise ValueError(f"{name}: claim requires at least one source")
        state = claim["state"]
        if state not in STATES:
            raise ValueError(f"{name}: unknown evidence state {state!r}")
        blockers = list(claim.get("missing", []))
        for key in claim.get("receipts", []):
            receipt = data["receipts"].get(key)
            problem = receipt_problem(path.parent, receipt) if receipt else "unregistered"
            if problem:
                blockers.append(f"{key} {problem}")
        if state in {"local replay", "observed"} and not claim.get("receipts"):
            raise ValueError(f"{name}: {state} requires a run receipt")
        if blockers:
            print(f"{name}: pending ({'; '.join(blockers)})")
        else:
            print(f"{name}: {state}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("index", nargs="?", type=Path,
                        help="private index to check; omit to print the audited inventory")
    args = parser.parse_args()
    try:
        audited = inventory()
        if args.index:
            verify(args.index.resolve(), audited)
        else:
            print(json.dumps(audited, indent=2))
    except (KeyError, IndexError, ValueError, OSError, TypeError) as error:
        parser.exit(2, f"{error}\n")


if __name__ == "__main__":
    main()
