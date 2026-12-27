"""Reconcile successful libtest results with the core acceptance inventory."""

import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INVENTORY = ROOT / "tests/fixtures/core-coverage.tsv"
CONTROLS = (
    "published_decisions_match_the_core_reference",
    "missing_published_case_fails_qualification",
    "eleven_core_known_answers_match_exact_bytes_and_digests_twice",
    "core_reference_matches_the_frozen_translation_reports",
    "generated_locks_protections_and_reached_limits_never_raise",
    "core_profiles_carry_only_their_cumulative_action_functions",
    "seeded_one_owner_map",
    "harden_repair_controls",
    "hold_controls_with_advanced_clock",
    "restore_authority_matrix",
)


def groups() -> list[list[str]]:
    expected = [f"H{row:02}" for row in range(1, 28)]
    expected += [f"B{row:02}" for row in range(1, 20)]
    rows = [
        line.split("\t")
        for line in INVENTORY.read_text().splitlines()
        if line and not line.startswith("#")
    ]
    if [row[0] for row in rows] != expected:
        raise SystemExit("Incomplete, duplicate or misordered core coverage inventory")
    return [*rows, ["separate controls", *CONTROLS]]


def main(log: Path) -> None:
    results = Counter(
        match.rsplit("::", 1)[-1]
        for match in re.findall(
            r"^test ([\w:]+)(?: - should panic)? \.\.\. ok$",
            log.read_text(),
            re.MULTILINE,
        )
    )

    failures = [
        f"{group}: {test} must pass exactly once, observed {results[test]}"
        for group, *tests in groups()
        for test in tests or ["<missing test mapping>"]
        if results[test] != 1
    ]
    if failures:
        raise SystemExit("\n".join(failures))
    print("27/27 Homefield groups and 19/19 B.6 rows passed, no skipped groups.")
    print("49/49 published decisions and 11/11 core known answers passed.")
    print("Separate controls passed, including the frozen reports for five projects.")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Usage: python3 scripts/check-core-coverage.py WORKSPACE_TEST_LOG | --list-tests")
    if sys.argv[1] == "--list-tests":
        print("\n".join(sorted({test for _, *tests in groups() for test in tests})))
    else:
        main(Path(sys.argv[1]))
