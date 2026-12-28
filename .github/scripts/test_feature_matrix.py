"""Local controls for the feature inventory and workspace evidence gate."""

import io
import runpy
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MATRIX = runpy.run_path(str(ROOT / "scripts/check-feature-matrix.py"))
PARTITIONS = MATRIX["PARTITIONS"]


class FeatureMatrix(unittest.TestCase):
    def test_partitions_cover_serial_inventory(self):
        self.assertCountEqual(
            (name for names in PARTITIONS for name in names),
            (name for name, _ in MATRIX["configurations"]()),
        )
        self.assertEqual(len(PARTITIONS), 6)

    def test_incomplete_inventory_is_rejected(self):
        for replacement, error in (
            (PARTITIONS[0][1:], "missing=\\['core'\\]"),
            ((*PARTITIONS[0], "l1"), "repeated=\\['l1'\\]"),
            ((*PARTITIONS[0], "l13"), "unexpected=\\['l13'\\]"),
        ):
            with self.subTest(error=error), self.assertRaisesRegex(ValueError, error):
                MATRIX["validate_partitions"]((replacement, *PARTITIONS[1:]))


class WorkspaceEvidence(unittest.TestCase):
    revision = "a" * 40
    attempt = "2"

    def setUp(self):
        self.needs = {
            "checks": {"result": "success", "outputs": {"revision": self.revision}},
            "feature_matrix": {"result": "success"},
        }
        self.evidence = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def verify(self, attempt=None):
        with redirect_stdout(io.StringIO()):
            MATRIX["verify_ci"](self.evidence, self.needs, self.revision, attempt or self.attempt)

    def write_logs(self):
        core = subprocess.check_output(
            [*MATRIX["CORE_COVERAGE"], "--list-tests"], cwd=ROOT, text=True
        ).splitlines()
        inventory = dict(MATRIX["configurations"]())
        for index, names in enumerate(PARTITIONS, start=1):
            path = self.evidence / f"feature-matrix-{self.attempt}-partition-{index}"
            path.mkdir()
            (path / "revision.txt").write_text(self.revision + "\n")
            for name in names:
                suites = MATRIX["expected_tests"](inventory[name])
                tests = set(core) | {test for test, count in suites.items() if count}
                (path / f"{name}.log").write_text(
                    "".join(f"test {test} ... ok\n" for test in sorted(tests))
                )

    def test_failed_skipped_cancelled_or_missing_job(self):
        for job in self.needs.copy():
            original = self.needs[job]
            for result in ("failure", "skipped", "cancelled", None):
                with self.subTest(job=job, result=result):
                    if result is None:
                        del self.needs[job]
                    else:
                        self.needs[job] = {"result": result}
                    with self.assertRaisesRegex(ValueError, f"{job}: expected success"):
                        self.verify()
            self.needs[job] = original

    def test_all_expected_evidence_is_accepted(self):
        self.write_logs()
        self.verify()

    def test_missing_partition_or_wrong_attempt_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "six partitions"):
            self.verify()
        self.write_logs()
        with self.assertRaisesRegex(ValueError, "six partitions"):
            self.verify(attempt="3")

    def test_duplicate_configuration_is_rejected(self):
        self.write_logs()
        partition = self.evidence / f"feature-matrix-{self.attempt}-partition-2"
        (partition / "core.log").touch()
        with self.assertRaisesRegex(ValueError, "expected exactly these files"):
            self.verify()

    def test_revision_mismatch_is_rejected(self):
        self.write_logs()
        partition = self.evidence / f"feature-matrix-{self.attempt}-partition-1"
        (partition / "revision.txt").write_text("other revision\n")
        with self.assertRaisesRegex(ValueError, "evidence revision does not match"):
            self.verify()
        self.needs["checks"]["outputs"].clear()
        with self.assertRaisesRegex(ValueError, "checks lack evidence"):
            self.verify()

    def test_missing_required_suite_is_rejected(self):
        self.write_logs()
        log = self.evidence / f"feature-matrix-{self.attempt}-partition-1" / "core.log"
        required = "disabled_inputs_retain_their_document_boundary"
        log.write_text(log.read_text().replace(f"test {required} ... ok\n", ""))
        with self.assertRaisesRegex(ValueError, f"{required}: expected 1 passing"):
            self.verify()
