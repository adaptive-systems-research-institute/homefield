"""Run the allowlisted evaluator against an operator-admitted ADA-30 route."""

import argparse
import datetime
import json
import math
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import time

from campaign_mcp import PROPOSALS, ROOT, digest, evaluate, reconcile, require


CONTROLLER = ROOT / ".opensymphony/campaign"
CASES = ".opensymphony/ada30/cases.json"
# The provider reports this revision for the admitted hosted catalog entry.
HOSTED_REPORTED_MODEL = "deepseek-v4-1-flash-261214"
CASE_BY_TURN = {("reader", 0): "reader", ("planner", 0): "planner", ("reader", 1): "control"}


def campaign(operation, output=None):
    result = subprocess.run(
        [CONTROLLER, operation], cwd=ROOT, capture_output=True, check=False, timeout=250,
    )
    require(result.returncode == 0, f"{operation} failed with status {result.returncode}")
    if output is not None:
        with output.open("xb") as private:
            private.write(result.stdout)
    return json.loads(result.stdout)


def read(path):
    return json.loads(path.read_bytes())


def check_cases(cases, controller_digest):
    """Bind the controller to the exact bytes of the frozen prompts."""
    require(digest(cases) == f"sha256:{controller_digest}",
            "frozen cases differ from the controller snapshot")


def check_seed(run, route, admission):
    """Bind the prepared estate to the seed snapshot in the admitted manifest."""
    manifest = (run / f"{route}-manifest.json").read_bytes()
    require(digest(manifest) == admission["manifest"],
            "manifest differs from the admitted digest")
    prepared = read(run / "preparation.json")["baseline_snapshot"]
    require(json.loads(manifest)["inputs"]["snapshot"] == prepared,
            "prepared estate differs from the admitted seed snapshot")


def check_admission(run, route):
    session = read(run / "session.json")
    probe = read(run / f"{route}-probe.json")
    scope = read(ROOT / ".opensymphony/ada30/scope.json")[route]
    admission = probe["admission"]
    observed = campaign("observe")
    controller = observed["controller"]
    require(
        observed["protocol"] == "inference-vm-v1"
        and controller["pin"] == probe["pin"] == admission["pin"] == session["pin"]
        and controller["state"] == "active"
        and controller["session"] == session["session"]
        and controller["snapshot_sha256"] == probe["snapshot_sha256"] == session["snapshot_sha256"]
        and probe["operation"] == f"{route}-probe"
        and probe["revision"] == scope["revision"]
        and probe["structured"] is True and probe["decision"] == {"status": "ready"}
        and admission == observed["admissions"][route]
        and admission["route"] == route
        and all(re.fullmatch(r"sha256:[0-9a-f]{64}", admission[key])
                for key in ("manifest", "owner", "safety")),
        f"{route} admission failed independent comparison",
    )
    check_cases((ROOT / CASES).read_bytes(), controller["snapshot_sha256"])
    check_seed(run, route, admission)
    if route == "hosted":
        prior = observed["admissions"]["local"]
        require(all(admission[key] != prior[key] for key in ("run", "manifest", "owner", "safety")),
                "hosted admission reused local evidence")
    return admission, controller


def route_tokens(route, scope, result):
    """Validate the operator observation before using its token counts."""
    if route == "local":
        boundary = result["boundary"]
        require(
            boundary["mode"] == route and boundary["case"] == result["case"]
            and boundary["run"] == result["run"]
            and boundary["boot_ms"] <= boundary["end_ms"] <= result["started_ms"]
            and result["direct"]["cost"] == 0 and "plexus_id" not in result,
            "invalid direct route",
        )
        counts = result["direct"]["tokens_input"], result["direct"]["tokens_output"]
    else:
        # Plexus runs inside the guest. Its request interval comes from
        # the independent usage record, not a completed local VM check.
        usage = result["usage"]
        require(
            route == "hosted" and "direct" not in result
            and result["independent_id_matches"] is True
            and re.fullmatch(r"[0-9a-f]{64}", result["capture_sha256"])
            and usage["requestId"] == result["plexus_id"]
            and usage["sessionId"] == result["run"]
            and usage["provider"] == scope["provider"]
            and usage["incomingModelAlias"] == scope["alias"]
            and usage["upstreamModel"] == scope["name"]
            and usage["responseStatus"] == "success" and usage["attemptCount"] == 1
            and usage["hasDebug"] is True and usage["isStreamed"] is False
            and usage.get("costTotal") in (None, 0)
            and usage["startTime"] == result["started_ms"]
            and usage["durationMs"] == result["ended_ms"] - result["started_ms"],
            "invalid Plexus observation",
        )
        counts = usage["tokensInput"], usage["tokensOutput"]
    require(all(type(n) is int and n >= 0 for n in counts), "invalid token counts")
    return sum(counts)


def check_freshness(inventory, until):
    """Reject an estate that would expire before the session ends."""
    for asset in json.loads(inventory)["assets"]:
        days = re.fullmatch(r"([1-9][0-9]*)d", asset["fresh_for"])
        require(days is not None, "unsupported inventory freshness period")
        confirmed = datetime.datetime.fromisoformat(asset["confirmed"].replace("Z", "+00:00"))
        require(confirmed.timestamp() + int(days[1]) * 86400 > until,
                "prepared inventory expires before the session ends")


def run_application(run, route):
    admission, controller = check_admission(run, route)
    now = time.time()
    require(admission["starts_at"] <= now < controller["session"]["until"],
            f"{route} application is outside the admitted start window")
    scope = read(ROOT / ".opensymphony/ada30/scope.json")[route]
    frozen = read(run / "preparation.json")["frozen_observation"]
    for name in ("local", "hosted"):
        inventory = run / name / "inventory.json"
        require(stat.S_IMODE(inventory.stat().st_mode) == 0o400
                and digest(inventory.read_bytes()) == frozen, "frozen inventory changed")
    check_freshness((run / route / "inventory.json").read_bytes(), controller["session"]["until"])
    settings = digest(json.dumps(admission, sort_keys=True).encode())
    last_hosted = 0.0

    def await_turn(case):
        nonlocal last_hosted
        if route == "hosted":
            time.sleep(max(0.0, last_hosted + 7 - time.monotonic()))
        _, live = check_admission(run, route)
        require(live["session"] == controller["session"], "campaign session changed")
        operation = f"{route}-{case}"
        result = campaign(operation, run / f"{operation}.json")
        if route == "hosted":
            last_hosted = time.monotonic()
        require(
            result["operation"] == operation and result["case"] == case
            and result["pin"] == admission["pin"]
            and result["snapshot_sha256"] == controller["snapshot_sha256"]
            and result["revision"] == scope["revision"] and result["structured"] is True
            and result["observer_expires_ms"] == live["session"]["purge_by"] * 1000
            and result["run"] == admission["run"]
            and result["started_ms"] >= math.floor(admission["starts_at"] * 1000)
            and result["started_ms"] < result["ended_ms"] < live["session"]["until"] * 1000,
            f"{operation} has missing or inconsistent live attribution",
        )
        item = {key: result[key] for key in ("started_ms", "ended_ms", "revision")}
        item.update(terminal="success", streamed=False)
        tokens = route_tokens(route, scope, result)
        if route == "local":
            item["direct"] = result["direct"]
        else:
            item["plexus_id"] = result["plexus_id"]
        if case == "planner":
            item["measurement"] = {
                "tokens": tokens,
                "seconds": math.ceil((item["ended_ms"] - item["started_ms"]) / 1000),
            }
        return result["decision"], item

    evaluation = evaluate(run / route, scope["name"], settings, await_turn)
    with (run / f"{route}-evaluation.json").open("x") as out:
        json.dump(evaluation, out)
    print(json.dumps(evaluation["audit"]))


def copy_frozen_files(directory, files, destination):
    """Copy verified bytes so reconciliation never writes to the frozen evidence."""
    for name, expected in files.items():
        path = directory / name
        require(Path(name).name == name and path.is_file() and not path.is_symlink(),
                "missing or invalid frozen capture file")
        content = path.read_bytes()
        require(digest(content) == f"sha256:{expected}", "frozen capture digest changed")
        (destination / name).write_bytes(content)


def attempt_case(attempt):
    key = attempt["key"]
    case = CASE_BY_TURN.get((key["role"], key["turn"]))
    require(case is not None and key["attempt"] == 0, "unexpected attempt turn")
    return case


def verify_plexus_attempts(directory, attempts, cases, scope):
    """Match each client-boundary chat completion to the admitted case."""
    for attempt in attempts:
        case = attempt_case(attempt)
        trace = read(directory / f'debug-{attempt["plexus_id"]}.json')
        require(trace["requestId"] == attempt["plexus_id"], "Plexus trace ID changed")
        provider_response = trace.get("rawResponse")
        if provider_response is None:
            provider_response = trace["rawResponseSnapshot"]
        require(
            trace["rawRequest"]["model"] == scope["alias"]
            and trace["transformedRequest"]["model"] == scope["name"]
            and provider_response["model"] == HOSTED_REPORTED_MODEL,
            "Plexus trace reports another model",
        )
        messages = trace["rawRequest"]["messages"]
        response = trace.get("transformedResponse")
        if response is None:
            response = trace["transformedResponseSnapshot"]
        choices = response["choices"]
        require(
            len(messages) == 1 and messages[0]["role"] == "user"
            and messages[0]["content"] == cases[case],
            "Plexus prompt does not match the admitted case",
        )
        require(
            len(choices) == 1
            and json.loads(choices[0]["message"]["content"]) == PROPOSALS[case],
            "Plexus reply does not match the admitted case",
        )


def verify_direct_attempts(directory, attempts, cases, credit):
    for attempt in attempts:
        case = attempt_case(attempt)
        direct = attempt["direct"]
        request = read(directory / f'{direct["request_ref"]}.json')
        terminal = read(directory / f'{direct["terminal_ref"]}.json')
        # The observer and evaluator stamp the same boundaries independently.
        require(
            type(request["at_ms"]) is int and type(terminal["at_ms"]) is int
            and request["at_ms"] <= terminal["at_ms"]
            and abs(request["at_ms"] - attempt["started_ms"]) <= 1000
            and abs(terminal["at_ms"] - attempt["ended_ms"]) <= 1000,
            "direct capture timing does not match the attempt",
        )
        require(
            request["value"]["credit"] == credit == terminal["value"]["credit"]
            and request["value"]["prompt"] == cases[case]
            and json.loads(terminal["value"]["answer"]) == PROPOSALS[case],
            "direct capture does not match the admitted case",
        )
        require(
            terminal["value"]["tokens"] == [direct["tokens_input"], direct["tokens_output"]]
            and all(type(n) is int and n >= 0 for n in terminal["value"]["tokens"]),
            "direct capture token counts do not match the attempt",
        )


def reconcile_application(run, route, capture_directory):
    scope = read(ROOT / ".opensymphony/ada30/scope.json")[route]
    probe = read(run / f"{route}-probe.json")
    freeze = read(run / f"{route}-freeze.json")
    evaluation = read(run / f"{route}-evaluation.json")
    admission = probe["admission"]
    cases = (ROOT / CASES).read_bytes()
    check_cases(cases, probe["snapshot_sha256"])
    check_seed(run, route, admission)
    frozen_files = freeze["digests"]
    require(
        freeze["route"] == route and freeze["session_pin"] == admission["pin"]
        and freeze["run"] == admission["run"] and freeze["attempt_count"] == 3
        and freeze["purge_by_unix"] * 1000 == probe["observer_expires_ms"]
        and all(re.fullmatch(r"[0-9a-f]{64}", value) for value in frozen_files.values()),
        f"{route} frozen capture does not match the admitted run",
    )
    capture_route = {"kind": "direct", "revision": scope["revision"]}
    if route == "local":
        references = {attempt["direct"][key] + ".json" for attempt in evaluation["attempts"]
                      for key in ("request_ref", "terminal_ref")}
        require(len(references) == 6,
                "direct attempt references do not match the independent freeze")
    else:
        references = {f"debug-{attempt['plexus_id']}.json" for attempt in evaluation["attempts"]}
        require(len(references) == 3, "hosted attempt references are not unique")
        references.add("usage-0.json")
        capture_route.update(
            kind="plexus", alias=scope["alias"], provider=scope["provider"],
            upstream_model=scope["name"], gateway_offset_ms=0,
        )
    require(references == frozen_files.keys(), "attempt references do not match the freeze")
    with tempfile.TemporaryDirectory() as temporary:
        working = Path(temporary)
        copy_frozen_files(capture_directory, frozen_files, working)
        cases = json.loads(cases)
        if route == "local":
            verify_direct_attempts(working, evaluation["attempts"], cases, scope["attribution"])
        else:
            verify_plexus_attempts(working, evaluation["attempts"], cases, scope)
        window = (
            math.floor(admission["starts_at"] * 1000),
            max(attempt["ended_ms"] for attempt in evaluation["attempts"]),
            probe["observer_expires_ms"],
        )
        report = reconcile(
            working, run / route, admission["run"], capture_route,
            "observer", window, evaluation,
        )
    with (run / f"{route}-report.json").open("x") as out:
        json.dump(report, out, indent=2)
    print(json.dumps(report["counts"]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("proof_directory", type=Path)
    parser.add_argument("route", choices=("local", "hosted"))
    phase = parser.add_mutually_exclusive_group()
    phase.add_argument("--check-admission", action="store_true")
    phase.add_argument("--reconcile", metavar="FROZEN_CAPTURE_DIRECTORY", type=Path)
    options = parser.parse_args()
    os.umask(0o077)
    if options.check_admission:
        admission, _ = check_admission(options.proof_directory, options.route)
        print(json.dumps({"route": options.route, "starts_at": admission["starts_at"]}))
    elif options.reconcile:
        reconcile_application(options.proof_directory, options.route, options.reconcile)
    else:
        run_application(options.proof_directory, options.route)


if __name__ == "__main__":
    try:
        main()
    except (LookupError, TypeError, RuntimeError, ValueError, OSError, subprocess.TimeoutExpired) as error:
        raise SystemExit(f"ADA-30 evaluator rejected the run ({type(error).__name__}): {error}")
