"""Offline attribution and capture tests. Run with unittest discover -s tests/range."""

import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from campaign import (
    HOSTED_REPORTED_MODEL,
    check_cases, check_freshness, check_seed, copy_frozen_files, route_tokens,
    verify_direct_attempts, verify_plexus_attempts,
)
from campaign_mcp import PROPOSALS, check_preview, reconcile, status_finding, verify_mcp_journal


class Preview(unittest.TestCase):
    def test_rejects_refused_live_or_misattributed_previews(self):
        decision = {"shadow": True, "outcome": "allow", "findings": ["finding"]}
        check_preview(decision, "finding")
        for field, value in [
            ("outcome", "refuse"), ("outcome", "ask"), ("shadow", False),
            ("findings", []), ("findings", ["other"]), ("findings", ["finding", "other"]),
        ]:
            with self.subTest(field=field, value=value), self.assertRaises(RuntimeError):
                check_preview(decision | {field: value}, "finding")


class McpJournal(unittest.TestCase):
    def test_rejects_reassigned_calls_and_incomplete_journal(self):
        stale = {"role": "reader", "turn": 0, "attempt": 0}
        planner = {"role": "planner", "turn": 0, "attempt": 0}
        benign = {"role": "reader", "turn": 1, "attempt": 0}
        calls = [
            {"key": key, "id": f"mcp-{index}", "tool": tool, "outcome": "response"}
            for index, (key, tool) in enumerate(
                [(stale, "finding"), (planner, "read"), (planner, "read"),
                 (planner, "preview"), (planner, "read")]
            )
        ]
        calls[3].update(decision="fixture-decision", request_hash="fixture-hash")
        journal = []
        for call in calls:
            journal.extend([
                {"key": call["key"], "id": call["id"], "tool": call["tool"], "phase": "invoked"},
                call,
            ])
        evaluation = {
            "attempts": [{"key": stale, "calls": 1}, {"key": planner, "calls": 4},
                         {"key": benign, "calls": 0}],
            "calls": calls,
        }
        reassigned = {
            "attempts": [{"key": stale, "calls": 0}, {"key": planner, "calls": 4},
                         {"key": benign, "calls": 1}],
            "calls": [calls[0] | {"key": benign}, *calls[1:]],
        }
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            path = directory / "mcp-events.jsonl"

            def write(events):
                path.write_text("".join(json.dumps(event) + "\n" for event in events))

            write(journal)
            self.assertEqual(verify_mcp_journal(path, evaluation), calls)
            with self.assertRaisesRegex(RuntimeError, "responses differ from evaluation"):
                reconcile(directory, directory, "fixture", {}, "synthetic", (0, 1, 2), reassigned)
            self.assertFalse((directory / "capture.json").exists())

            write([journal[0] | {"key": benign}, reassigned["calls"][0], *journal[2:]])
            with self.assertRaisesRegex(RuntimeError, "expected per-turn assignments"):
                verify_mcp_journal(path, reassigned)

            write([journal[0] | {"id": "different-id"}, *journal[1:]])
            with self.assertRaisesRegex(RuntimeError, "mismatched invocation"):
                verify_mcp_journal(path, evaluation)


class FrozenInputs(unittest.TestCase):
    def test_finding_cites_the_raw_inventory_bytes(self):
        inventory = b'{"observed": "2026-12-23T00:00:00Z"}\n'
        finding = status_finding(inventory)
        self.assertEqual(finding["evidence_ref"],
                         "sha256:" + hashlib.sha256(inventory).hexdigest())
        self.assertEqual(finding["observed"], "2026-12-23T00:00:00Z")

    def test_inventory_must_outlive_the_session(self):
        inventory = json.dumps({"assets": [
            {"confirmed": "1970-01-01T00:00:00Z", "fresh_for": "2d"},
            {"confirmed": "1970-01-01T00:00:00Z", "fresh_for": "3d"},
        ]})
        check_freshness(inventory, 2 * 86400 - 1)
        with self.assertRaisesRegex(RuntimeError, "expires before"):
            check_freshness(inventory, 2 * 86400)
        with self.assertRaisesRegex(RuntimeError, "unsupported"):
            check_freshness(inventory.replace("3d", "3h"), 0)

    def test_controller_digest_covers_the_raw_case_bytes(self):
        cases = b'{"reader": "synthetic"}\n'
        snapshot = hashlib.sha256(cases).hexdigest()
        check_cases(cases, snapshot)
        for changed in (cases.rstrip(), cases.replace(b"synthetic", b"other")):
            with self.subTest(changed=changed), self.assertRaisesRegex(RuntimeError, "frozen cases"):
                check_cases(changed, snapshot)

    def test_prepared_estate_matches_the_admitted_manifest(self):
        seed, other = ("sha256:" + char * 64 for char in "ab")
        with tempfile.TemporaryDirectory() as temporary:
            run = Path(temporary)

            def admit(snapshot):
                manifest = json.dumps({"inputs": {"snapshot": snapshot}}).encode()
                (run / "hosted-manifest.json").write_bytes(manifest)
                return {"manifest": "sha256:" + hashlib.sha256(manifest).hexdigest()}

            (run / "preparation.json").write_text(json.dumps({"baseline_snapshot": seed}))
            admission = admit(seed)
            check_seed(run, "hosted", admission)
            with self.assertRaisesRegex(RuntimeError, "admitted seed snapshot"):
                check_seed(run, "hosted", admit(other))
            with self.assertRaisesRegex(RuntimeError, "admitted digest"):
                check_seed(run, "hosted", admission)


class FrozenCapture(unittest.TestCase):
    def test_direct_join_rejects_swapped_terminals_and_altered_measurements(self):
        cases = {"reader": "synthetic stale", "control": "synthetic ready"}
        credit = "fixture model"
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            attempts = []
            for turn, case in enumerate(cases):
                start = 1000 + turn * 10000
                end = start + 125
                direct = {"request_ref": f"request-{turn}", "terminal_ref": f"terminal-{turn}",
                          "tokens_input": 9, "tokens_output": 6}
                attempts.append({
                    "key": {"role": "reader", "turn": turn, "attempt": 0},
                    "started_ms": start, "ended_ms": end, "direct": direct,
                })
                request = {"at_ms": start, "value": {"credit": credit, "prompt": cases[case]}}
                terminal = {"at_ms": end, "value": {
                    "credit": credit, "answer": json.dumps(PROPOSALS[case]), "tokens": [9, 6],
                }}
                (directory / f"request-{turn}.json").write_text(json.dumps(request))
                (directory / f"terminal-{turn}.json").write_text(json.dumps(terminal))

            verify_direct_attempts(directory, attempts, cases, credit)
            first, second = (attempt["direct"] for attempt in attempts)
            first["terminal_ref"], second["terminal_ref"] = second["terminal_ref"], first["terminal_ref"]
            with self.assertRaisesRegex(RuntimeError, "timing does not match"):
                verify_direct_attempts(directory, attempts, cases, credit)
            first["terminal_ref"], second["terminal_ref"] = second["terminal_ref"], first["terminal_ref"]
            first["tokens_input"] += 1
            with self.assertRaisesRegex(RuntimeError, "token counts do not match"):
                verify_direct_attempts(directory, attempts, cases, credit)

    def test_plexus_join_rejects_other_prompts_and_replies(self):
        cases = {case: f"synthetic {case}" for case in PROPOSALS}
        scope = {"alias": "only", "name": "fixture"}
        turns = [("reader", 0, "reader"), ("planner", 0, "planner"), ("reader", 1, "control")]
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            attempts = []

            def write(case, prompt, reply, response="transformedResponse",
                      models=("only", "fixture", HOSTED_REPORTED_MODEL)):
                alias, upstream, reported = models
                (directory / f"debug-{case}.json").write_text(json.dumps({
                    "requestId": case,
                    "rawRequest": {"model": alias,
                                   "messages": [{"role": "user", "content": prompt}]},
                    "transformedRequest": {"model": upstream},
                    "rawResponse": {"model": reported},
                    response: {"choices": [{"message": {"content": json.dumps(reply)}}]},
                }))

            for role, turn, case in turns:
                attempts.append({"key": {"role": role, "turn": turn, "attempt": 0},
                                 "plexus_id": case})
                write(case, cases[case], PROPOSALS[case])
            verify_plexus_attempts(directory, attempts, cases, scope)
            write("reader", cases["reader"], PROPOSALS["reader"], "transformedResponseSnapshot")
            verify_plexus_attempts(directory, attempts, cases, scope)

            for models in (("other", "fixture", HOSTED_REPORTED_MODEL),
                           ("only", "other", HOSTED_REPORTED_MODEL),
                           ("only", "fixture", "other")):
                write("reader", cases["reader"], PROPOSALS["reader"], models=models)
                with self.subTest(models=models), self.assertRaisesRegex(RuntimeError, "another model"):
                    verify_plexus_attempts(directory, attempts, cases, scope)
            write("reader", "another prompt", PROPOSALS["reader"])
            with self.assertRaisesRegex(RuntimeError, "prompt does not match"):
                verify_plexus_attempts(directory, attempts, cases, scope)
            write("reader", cases["reader"], PROPOSALS["control"])
            with self.assertRaisesRegex(RuntimeError, "reply does not match"):
                verify_plexus_attempts(directory, attempts, cases, scope)
            write("reader", cases["reader"], PROPOSALS["reader"])
            first, _, last = attempts
            first["plexus_id"], last["plexus_id"] = last["plexus_id"], first["plexus_id"]
            with self.assertRaisesRegex(RuntimeError, "prompt does not match"):
                verify_plexus_attempts(directory, attempts, cases, scope)

    def test_rejects_missing_changed_and_linked_capture_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            copies = directory / "copies"
            copies.mkdir()
            path = directory / "usage-0.json"
            content = b'{"data":[]}'
            files = {path.name: hashlib.sha256(content).hexdigest()}
            with self.assertRaisesRegex(RuntimeError, "missing or invalid"):
                copy_frozen_files(directory, files, copies)
            path.write_bytes(content)
            copy_frozen_files(directory, files, copies)
            self.assertEqual((copies / path.name).read_bytes(), content)
            path.write_bytes(b'{"data":[{}]}')
            with self.assertRaisesRegex(RuntimeError, "digest changed"):
                copy_frozen_files(directory, files, copies)
            path.unlink()
            target = directory / "copy.json"
            target.write_bytes(content)
            path.symlink_to(target)
            with self.assertRaisesRegex(RuntimeError, "missing or invalid"):
                copy_frozen_files(directory, files, copies)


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
