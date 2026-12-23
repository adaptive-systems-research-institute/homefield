"""Offline attribution and capture tests. Run with unittest discover -s tests/range."""

import hashlib
from pathlib import Path
import tempfile
import unittest

from campaign import route_tokens, verify_frozen_files


class FrozenCapture(unittest.TestCase):
    def test_rejects_missing_changed_and_linked_capture_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            path = directory / "usage-0.json"
            content = b'{"data":[]}'
            files = {path.name: hashlib.sha256(content).hexdigest()}
            with self.assertRaisesRegex(RuntimeError, "missing or invalid"):
                verify_frozen_files(directory, files)
            path.write_bytes(content)
            verify_frozen_files(directory, files)
            path.write_bytes(b'{"data":[{}]}')
            with self.assertRaisesRegex(RuntimeError, "digest changed"):
                verify_frozen_files(directory, files)
            path.unlink()
            target = directory / "copy.json"
            target.write_bytes(content)
            path.symlink_to(target)
            with self.assertRaisesRegex(RuntimeError, "missing or invalid"):
                verify_frozen_files(directory, files)


class RouteTokens(unittest.TestCase):
    def test_plexus_joins_the_usage_record_without_a_local_boot_interval(self):
        scope = {"alias": "only", "provider": "fixture", "name": "fixture-model"}
        usage = {
            "requestId": "request", "sessionId": "run", "provider": "fixture",
            "incomingModelAlias": "only", "upstreamModel": "fixture-model",
            "hasDebug": True, "isStreamed": False, "costTotal": None,
            "responseStatus": "success", "attemptCount": 1,
            "startTime": 1000, "durationMs": 123, "tokensInput": 4, "tokensOutput": 5,
        }
        result = {
            "plexus_id": "request", "run": "run", "usage": usage,
            "started_ms": 1000, "ended_ms": 1123, "independent_id_matches": True,
            "capture_sha256": "f" * 64,
        }
        self.assertEqual(route_tokens("hosted", scope, result), 9)
        for field, value in [
            ("requestId", "other"), ("sessionId", "other"), ("provider", "other"),
            ("incomingModelAlias", "other"), ("upstreamModel", "other"),
            ("responseStatus", "failed"), ("attemptCount", 2), ("hasDebug", False),
            ("isStreamed", True), ("costTotal", 1), ("startTime", 900),
            ("durationMs", 124), ("tokensInput", -1), ("tokensOutput", True),
        ]:
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                route_tokens("hosted", scope, result | {"usage": usage | {field: value}})

    def test_direct_inference_requires_a_completed_boundary_check(self):
        result = {
            "case": "reader", "run": "run", "started_ms": 123,
            "boundary": {"case": "reader", "mode": "local", "run": "run",
                         "boot_ms": 10, "end_ms": 122},
            "direct": {"tokens_input": 2, "tokens_output": 3, "cost": 0},
        }
        self.assertEqual(route_tokens("local", {}, result), 5)
        result["boundary"]["end_ms"] = 124
        with self.assertRaises(RuntimeError):
            route_tokens("local", {}, result)
