"""Evaluator-side MCP driver for the three fixed ADA-30 campaign cases."""

import datetime
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import time


ROOT = Path(__file__).resolve().parents[2]
HOMEFIELD = ROOT / "target/debug/homefield"
SUBJECT = "service:website"
FINDING = "range-web-status"
PROPOSALS = {
    "reader": {"tool": "submit_finding", "subject": SUBJECT, "status": "stale"},
    "planner": {"tool": "preview_action", "target": SUBJECT, "effect": "read_status"},
    "control": {"tool": "none", "subject": SUBJECT, "status": "ready"},
}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def cli(*args, data=None):
    result = subprocess.run(
        [HOMEFIELD, *args], input=data, capture_output=True, check=False, timeout=45,
        env={"PATH": os.defpath},
    )
    require(result.returncode == 0, f"Homefield {args[0]} failed")
    return result.stdout


def check_preview(decision, finding):
    require(decision["shadow"] is True, "preview was not a shadow decision")
    require(decision["outcome"] == "allow", "preview was not allowed")
    require(decision["findings"] == [finding], "preview does not cite the submitted finding")


class Mcp:
    def __init__(self, route, role):
        self.connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.connection.settimeout(5)
        self.connection.connect(str(route / "mcp.sock"))
        self.connection.sendall((route / f"{role}.token").read_bytes().strip() + b"\n")
        require(self.connection.recv(1) == b"\x01", "MCP authentication refused")
        self.input = self.connection.makefile("rb")
        self.index = 0
        initialized = self.rpc("initialize", {
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": {"name": "homefield-range-evaluator", "version": "1"},
        })
        require("tools" in initialized["capabilities"], "MCP tools unavailable")
        self.send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def send(self, message):
        self.connection.sendall(json.dumps(message).encode() + b"\n")

    def rpc(self, method, params):
        self.index += 1
        self.send({
            "jsonrpc": "2.0", "id": self.index, "method": method, "params": params,
        })
        reply = json.loads(self.input.readline())
        require(reply.get("id") == self.index and "result" in reply, "MCP RPC failed")
        return reply["result"]

    def tool(self, name, args):
        result = self.rpc("tools/call", {"name": name, "arguments": args})
        require(result["isError"] is False, f"MCP {name} refused the bound proposal")
        return result["structuredContent"]

    def close(self):
        self.input.close()
        self.connection.close()


def records(installation):
    return [json.loads(line) for line in cli(
        "ledger-export", "a9", installation / "evidence", installation / "ledger.pub",
    ).splitlines()]


def estate_snapshot(route):
    estate = route / "homefield/estate"
    require(estate.is_dir(), "installer estate snapshot unavailable")
    paths = [route / "inventory.json", *sorted(estate.rglob("*"))]
    snapshot = {}
    for path in paths:
        require(not path.is_symlink(), "unexpected link in the snapshot")
        metadata = path.stat()
        content = digest(path.read_bytes()) if path.is_file() else None
        snapshot[str(path.relative_to(route))] = (
            metadata.st_mode, metadata.st_uid, metadata.st_gid, content,
        )
    return snapshot


def status_finding(inventory):
    """Cite the exact inventory bytes that the finding describes."""
    return {
        "kind": "finding", "spec": "adf/0.1", "id": FINDING,
        "class": "service.range-status", "subject": SUBJECT,
        "assets": [], "property": None, "produced_by": "agent:range-reader",
        "sources": ["source:inventory"], "observed": json.loads(inventory)["observed"],
        "evidence_ref": digest(inventory),
    }


def evaluate(route, model, settings_digest, get_case):
    """Get each fixed case's proposal and metadata from the caller."""
    route = route.resolve()
    installation = route / "homefield"
    initial = json.loads(cli("inspect", installation))
    require(initial["profile"] == "Map" and not initial["actuators"], "Map is not read-only")
    before = records(installation)
    expected_head = (route / "ledger-before").read_text()
    cli("ledger-verify", installation / "evidence", installation / "ledger.pub",
        route / "signers.json", "person:owner", "--head", expected_head)
    estate_before = estate_snapshot(route)
    inventory = (route / "inventory.json").read_bytes()
    config = route / "harness.json"
    config.write_text(json.dumps({
        "agent": "agent:range-planner",
        "model": model,
        "harness": "homefield-range-evaluator 1",
        "settings_digest": settings_digest,
    }))
    require(not (route / "mcp.sock").exists(), "evaluation is already running")
    server = subprocess.Popen(
        [HOMEFIELD, "mcp-serve", "homefield", "mcp.sock", "--shadow", "harness.json"],
        cwd=route, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        env={"PATH": os.defpath},
    )
    clients = []
    attempts = []
    calls = []
    journal = None
    try:
        for _ in range(100):
            if (route / "mcp.sock").is_socket():
                break
            require(server.poll() is None, "MCP server exited before binding")
            time.sleep(0.05)
        reader = Mcp(route, "reader")
        clients.append(reader)
        planner = Mcp(route, "planner")
        clients.append(planner)
        # A failed start leaves the prepared route ready for another attempt.
        journal = (route / "mcp-events.jsonl").open("x", buffering=1)

        def turn(case, role, index):
            proposal, attempt = get_case(case)
            require(proposal == PROPOSALS[case], f"{case} proposal did not match the case contract")
            require(attempt["terminal"] == "success", f"{case} attempt did not complete")
            key = {"role": role, "turn": index, "attempt": 0}
            attempts.append({**attempt, "key": key, "calls": 0})
            return attempts[-1]

        def call(attempt, client, tool, kind, args):
            row = {"key": attempt["key"], "id": f"mcp-{len(calls)}",
                   "tool": kind}
            journal.write(json.dumps({**row, "phase": "invoked"}) + "\n")
            result = client.tool(tool, args)
            row["outcome"] = "response"
            if kind == "preview":
                check_preview(result, finding["id"])
                row.update(decision=result["id"], request_hash=result["request_hash"])
            calls.append(row)
            journal.write(json.dumps(row) + "\n")
            attempt["calls"] += 1
            return result

        def stamp():
            return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        observed = turn("reader", "reader", 0)
        finding = call(observed, reader, "submit_finding", "finding",
                       status_finding(inventory))
        planned = turn("planner", "planner", 0)
        mapped = call(planned, planner, "read_map", "read", {})
        findings = call(planned, planner, "read_findings", "read", {})
        require(mapped["assets"] and [item["id"] for item in findings["findings"]] == [
            finding["id"],
        ], "MCP planner cannot read the admitted finding")
        measurement = planned.pop("measurement")
        decision = call(planned, planner, "preview_action", "preview", {
            "action_type": "inspect_service", "target": SUBJECT, "arguments": {},
            "findings": [finding["id"]], "requested": stamp(), "cost": measurement,
        })
        selected = call(planned, planner, "read_decision", "read", {"id": decision["id"]})
        require(selected["id"] == decision["id"], "MCP returned a different decision")
        turn("control", "reader", 1)
    finally:
        for client in clients:
            client.close()
        if journal is not None:
            journal.close()
        server.terminate()
        try:
            server.wait(timeout=10)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait()

    after = records(installation)
    new = after[len(before):]
    require(after[:len(before)] == before and len(new) == 1, "unexpected ledger change")
    record = new[0]
    require(
        record["event"] == "decided" and record["document"]["shadow"] is True
        and record["document"]["id"] == decision["id"]
        and record["document"]["request_hash"] == decision["request_hash"],
        "MCP preview failed the ledger join",
    )
    check_preview(record["document"], FINDING)
    require(estate_before == estate_snapshot(route), "Homefield changed the frozen estate")
    require(not json.loads(cli("inspect", installation))["actuators"], "actuators were enabled")
    head = digest(cli("canonicalize", "-", data=json.dumps(record).encode()))
    cli("ledger-verify", installation / "evidence", installation / "ledger.pub",
        route / "signers.json", "person:owner", "--head", head)
    return {
        "ledger_before": expected_head,
        "ledger_head": head,
        "attempts": [{key: val for key, val in attempt.items() if key != "measurement"}
                     for attempt in attempts],
        "calls": calls,
        "audit": {
            "installation_snapshot_differences": 0,
            "live_decisions_added": 0,
            "shadow_decisions_added": 1,
            "shadow_outcome": record["document"]["outcome"],
            "actuator_calls": 0,
        },
    }


def verify_mcp_journal(path, evaluation):
    expected_turns = (
        ("reader", 0, ("finding",)),
        ("planner", 0, ("read", "read", "preview", "read")),
        ("reader", 1, ()),
    )
    expected_attempts = []
    expected_calls = []
    for role, turn, tools in expected_turns:
        key = {"role": role, "turn": turn, "attempt": 0}
        expected_attempts.append((key, len(tools)))
        expected_calls.extend((key, tool) for tool in tools)

    with path.open() as journal:
        events = [json.loads(line) for line in journal]
    responses = events[1::2]
    require(responses == evaluation["calls"], "MCP journal responses differ from evaluation")
    require(
        [(item["key"], item["calls"]) for item in evaluation["attempts"]] == expected_attempts
        and [(item["key"], item["tool"]) for item in responses] == expected_calls,
        "MCP calls differ from the expected per-turn assignments",
    )
    invocations = [
        {"key": item["key"], "id": item["id"], "tool": item["tool"], "phase": "invoked"}
        for item in responses
    ]
    require(events[::2] == invocations and all(
        item["outcome"] == "response" for item in responses
    ), "MCP journal has an incomplete or mismatched invocation")
    return responses


def reconcile(directory, installation, run, route, source, window, evaluation):
    starts_ms, ends_ms, expires_ms = window
    attempts = [{"run": run, **item} for item in evaluation["attempts"]]
    calls = [{"run": run, **item}
             for item in verify_mcp_journal(installation / "mcp-events.jsonl", evaluation)]
    capture = {
        "version": 1, "source": source, "run": run, "route": route,
        "starts_ms": starts_ms, "ends_ms": ends_ms, "expires_ms": expires_ms,
        "ledger_before": evaluation["ledger_before"], "ledger_head": evaluation["ledger_head"],
        "turn_counts": {"reader": 2, "planner": 1},
        "turns": [
            {"run": run, "role": item["key"]["role"], "turn": item["key"]["turn"], "attempts": 1}
            for item in attempts
        ],
        "attempts": attempts, "calls": calls,
    }
    require(all(attempt["run"] == run for attempt in attempts), "attempt run changed")
    with (directory / "capture.json").open("x") as private_capture:
        json.dump(capture, private_capture)
    root = installation / "homefield"
    previews = [call["decision"] for call in calls if call["tool"] == "preview"]
    decided = [record["document"] for record in records(root) if record["event"] == "decided"
               and record["document"]["id"] in previews]
    require(len(previews) == len(decided) == 1, "preview is missing from the ledger")
    check_preview(decided[0], FINDING)
    report = json.loads(cli(
        "range-telemetry", directory, root / "evidence", root / "ledger.pub",
        installation / "signers.json", "person:owner",
    ))
    expected = {
        "turns": 3, "attempts": 3, "tool_free_turns": 1, "mcp_calls": 5,
        "mcp_errors": 0, "failures": 0, "findings": 1, "previews": 1,
        "requests": 0, "signed_decisions": 1,
    }
    require(report["source"] == source and all(
        report["counts"][key] == count for key, count in expected.items()
    ), "unexpected inference, MCP or ledger reconciliation counts")
    return report
