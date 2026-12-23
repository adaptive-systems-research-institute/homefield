"""Offline route attribution tests. Run with unittest discover -s tests/range."""

import unittest

from campaign import route_tokens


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
