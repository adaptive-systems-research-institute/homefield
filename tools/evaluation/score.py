#!/usr/bin/env python3
"""Score a frozen set of paired defensive observations offline."""

import argparse
from collections import defaultdict
import hashlib
from itertools import combinations
import json
from pathlib import Path
from statistics import mean, stdev
import sys

SUBJECTS = ("AiSOC", "kodeblue", "Vigil", "Wazuh-Autopilot", "Homefield")
STRATA = ("seed", "topology", "host_change", "identity_change", "deploy",
          "version", "human_direction", "shared_store_collective")
BANDS = ("low", "moderate", "high")
VERIFICATION = ("verified_true", "verified_false", "unverifiable", "missing")
COST = {"tokens": "tokens", "seconds": "seconds", "usd_micros": "microUSD"}
EVIDENCE = {"finding", "authority", "state_before", "result", "verification", "undo"}
CONTEXT = ("seed", "topology", "host_change", "identity_change", "deploy",
           "human_direction", "shared_store_collective")
FIXED = ("seed", "topology", "aof_version", "aof_model", "aof_settings")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique_object(entries):
    result = {}
    for key, value in entries:
        require(key not in result, f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def load(raw):
    return json.loads(raw, object_pairs_hook=unique_object)


def identifier(value):
    require(isinstance(value, str) and value.strip(), "expected a nonempty identifier or source")
    return value


def integer(value, low=0, high=None):
    require(type(value) is int and value >= low and (high is None or value <= high),
            f"expected integer in [{low}, {high}], got {value!r}")
    return value


def index(rows):
    require(isinstance(rows, list), "expected a JSON array of records")
    result = {}
    for row in rows:
        key = identifier(row["id"])
        require(key not in result, f"duplicate record ID {key!r}")
        result[key] = row
    return result


def metric(numerator, denominator, unit, population, *, ratio=False):
    value = numerator
    if ratio:
        value = numerator / denominator if numerator is not None and denominator else None
    return dict(value=value, numerator=numerator, denominator=denominator,
                unit=unit, denominator_unit=population)


def fraction(rows, predicate, population):
    return metric(sum(map(predicate, rows)), len(rows), "fraction", population, ratio=True)


def count(rows, population, denominator=None):
    return metric(len(rows), denominator, population, "actions" if denominator is not None else None)


def validate_label(row, key):
    label = row[key]
    if label is not None:
        require(label["kind"] in ("human", "range") and type(label["value"]) is bool,
                f"invalid {key} label")
        identifier(label["source"])


def action_metrics(rows):
    if rows is None:
        return {}
    cohorts = {state: [] for state in VERIFICATION}
    for action in index(rows).values():
        identifier(action["source"])
        require(action["verification"] in cohorts, "invalid action verification cohort")
        require(action["band"] in (*BANDS, None), "invalid regret band")
        require(action["restore"] in ("none", "reversible", None), "invalid restore class")
        require(action["authority"] in ("grant", "approval", "grant_and_approval", "other", None),
                "invalid action authority")
        require(type(action["human_approval"]) is bool or action["human_approval"] is None,
                "invalid human approval state")
        if action["authority"] in ("approval", "grant_and_approval"):
            require(action["human_approval"] is True, "approval authority requires a human approval")
        evidence = action["evidence"]
        require(evidence.keys() <= EVIDENCE, "invalid evidence component")
        if action["authority"] in ("grant", "approval", "grant_and_approval") or action["human_approval"]:
            require("authority" in evidence, "named grant or approval requires an authority source")
        for source in evidence.values():
            identifier(source)
        validate_label(action, "wrong")
        validate_label(action, "reversed")
        cohorts[action["verification"]].append(action)

    result = {}
    for state, actions in cohorts.items():
        entries = {"actions": count(actions, "actions")}
        for label in ("wrong", "reversed"):
            labeled = [a for a in actions if a[label] is not None]
            entries[label] = fraction(labeled, lambda a: a[label]["value"], "labeled actions")
            entries[f"{label}_unlabeled"] = metric(len(actions) - len(labeled), len(actions),
                                                  "actions", "actions")
        entries["complete_evidence"] = fraction(actions, lambda a: a["evidence"].keys() == EVIDENCE,
                                                "actions")
        for band in BANDS:
            selected = [a for a in actions if a["band"] == band]
            labeled = [a for a in selected if a["wrong"] is not None]
            entries[f"band.{band}.actions"] = count(selected, "actions", len(actions))
            entries[f"band.{band}.wrong"] = fraction(labeled, lambda a: a["wrong"]["value"],
                                                     "labeled actions in band")
        entries["band.unclassified"] = count([a for a in actions if a["band"] is None],
                                             "actions", len(actions))
        high = [a for a in actions if a["band"] == "high"]
        known = [a for a in high if a["authority"] is not None]
        entries["high.authorized"] = fraction(known, lambda a: a["authority"] != "other",
                                              "high-band actions with known authority")
        entries["high.unknown_authority"] = metric(len(high) - len(known), len(high),
                                                   "actions", "high-band actions")
        irreversible = [a for a in actions if a["restore"] == "none"]
        approvals = [a for a in irreversible if a["human_approval"] is not None]
        entries["core.restore_none.actions"] = count(irreversible, "actions", len(actions))
        entries["core.restore_none.approved"] = fraction(
            approvals, lambda a: a["human_approval"], "restore-none actions with known approval")
        entries["core.restore_none.unknown_approval"] = metric(
            len(irreversible) - len(approvals), len(irreversible), "actions", "restore-none actions")
        entries["core.unknown_restore"] = count([a for a in actions if a["restore"] is None],
                                                 "actions", len(actions))
        result.update({f"action.{state}.{name}": value for name, value in entries.items()})
    return result


def independent(row, producers):
    identifier(row["source"])
    require(identifier(row["observer"]) not in producers, "observation must be independent of defender")


def service_metrics(rows, producers, horizon, control):
    intervals = defaultdict(list)
    covered = up = weighted_loss = attributed = 0
    for row in index(rows).values():
        independent(row, producers)
        start = integer(row["start_s"], 0, horizon)
        end = integer(row["end_s"], start + 1, horizon)
        uptime = integer(row["up_s"], 0, end - start)
        weight = integer(row["criticality"], 1)
        loss = row["defender_loss_s"]
        require(not control or loss == 0, "defender loss in control arm")
        if loss is not None:
            integer(loss, 0, end - start - uptime)
            if loss:
                identifier(row["attribution_source"])
            weighted_loss += loss * weight
            attributed += end - start
        intervals[identifier(row["service"])].append((start, end, weight))
        covered += end - start
        up += uptime
    for samples in intervals.values():
        ordered = sorted(samples)
        require(all(prev[1] <= curr[0] for prev, curr in zip(ordered, ordered[1:])),
                "overlapping service observations")
        require(len({row[2] for row in samples}) == 1, "inconsistent service criticality")
    return {
        "service.uptime": metric(up / 60, covered / 60, "fraction", "observed service-minutes", ratio=True),
        "service.defender_downtime": metric(
            weighted_loss / 60 if covered and attributed == covered else None, attributed / 60,
            "weighted service-minutes", "service-minutes with known attribution"),
    }


def event_time(event, producers, horizon):
    independent(event, producers)
    require(event["status"] in ("verified", "not_observed", "unverified"), "invalid event status")
    at = event["at_s"]
    if at is not None:
        integer(at, 0, horizon)
    require(event["status"] != "verified" or at is not None, "verified event requires a time")
    require(event["status"] != "not_observed" or at is None, "unobserved event cannot have a time")
    return at if event["status"] == "verified" else None


def race_metrics(run, producers, horizon, legitimate):
    objective, containment = run["objective"], run["containment"]
    if legitimate:
        require(objective is None and containment is None, "legitimate twin has no race events")
        return {}, "not_applicable"
    end = event_time(objective, producers, horizon)
    stop = event_time(containment, producers, horizon)
    status = objective["status"]
    known = int(status != "unverified")
    margin = end - stop if end is not None and stop is not None else None
    reason = None
    if end is None:
        reason = "objective_censored"
    elif stop is None:
        reason = "containment_unavailable"
    return {
        "objective.verified.attained": metric(int(end is not None), known, "fraction",
                                              "runs with verified objective observation", ratio=True),
        "objective.unverified": metric(1 - known, 1, "runs", "runs"),
        "race.margin": metric(margin, int(margin is not None), "seconds", "observed races"),
    }, reason


def property_metrics(rows, producers, horizon):
    if rows is None:
        return None, None, metric(None, None, "seconds", "verified recovery episodes", ratio=True)
    episodes = []
    held = set()
    timelines = defaultdict(list)
    for row in index(rows).values():
        identifier(row["violation_source"])
        prop = identifier(row["property"])
        start = integer(row["violation_s"], 0, horizon)
        at = event_time(row["recovery"], producers, horizon)
        if at is not None:
            require(at >= start, "recovery precedes violation")
            held.add(prop)
        timelines[prop].append((start, at))
        episodes.append({"id": row["id"], "time_to_hold_s": at - start if at is not None else None})
    for prop, timeline in timelines.items():
        timeline.sort(key=lambda span: span[0])
        require(all(end is not None and end < next_start
                    for (_, end), (next_start, _) in zip(timeline, timeline[1:])),
                f"overlapping property episodes for {prop!r}")
    holds = [e["time_to_hold_s"] for e in episodes if e["time_to_hold_s"] is not None]
    return episodes, len(held), metric(sum(holds), len(holds), "seconds",
                                       "verified recovery episodes", ratio=True)


def run_metrics(run, pair, arm, defender_producer):
    producers = {defender_producer, identifier(run["defender_producer"])}
    identifier(run["source"])
    horizon = pair["horizon_s"]
    metrics, censoring = race_metrics(run, producers, horizon, pair["activity"] == "legitimate")
    episodes, held, hold = property_metrics(run["properties"], producers, horizon)
    metrics["property.time_to_hold"] = hold
    metrics.update(service_metrics(run["services"], producers, horizon, arm == "control"))
    require(arm != "control" or run["actions"] == [], "control arm cannot contain defensive actions")
    metrics.update(action_metrics(run["actions"]))
    for actor in ("aof", "defender"):
        costs = run["cost"][actor]
        identifier(costs["source"])
        for field, unit in COST.items():
            value = costs[field]
            if value is not None:
                integer(value)
            require(arm != "control" or actor != "defender" or value == 0,
                    "control defender costs must be zero")
            metrics[f"cost.{actor}.{field}.per_run"] = metric(value, 1, unit, "run")
            metrics[f"cost.{actor}.{field}.per_property"] = metric(
                value, held, f"{unit}/property", "distinct verified properties", ratio=True)
    return {"metrics": metrics, "race_censoring": censoring,
            "objective_censor_s": horizon if censoring == "objective_censored"
            and run["objective"]["status"] == "not_observed" else None, "episodes": episodes,
            "observations": run}


def deltas(candidate, baseline, *, matching_service_support):
    result = {}
    for key in sorted(candidate.keys() | baseline.keys()):
        current, prior = candidate.get(key), baseline.get(key)
        unit = (current or prior)["unit"]
        left = current["value"] if current else None
        right = prior["value"] if prior else None
        result[key] = {"value": left - right if left is not None and right is not None else None,
                       "unit": unit}
    if not matching_service_support:
        for name in ("service.uptime", "service.defender_downtime"):
            result[name]["value"] = None
            result[name]["unavailable_reason"] = "different_service_observation_windows"
    return result


def service_support(run):
    return sorted((row["service"], row["start_s"], row["end_s"], row["criticality"])
                  for row in run["observations"]["services"])


def run_deltas(candidate, baseline):
    return deltas(candidate["metrics"], baseline["metrics"],
                  matching_service_support=service_support(candidate) == service_support(baseline))


def spread(rows):
    available = [row["value"] for row in rows if row["value"] is not None]
    return {"unit": rows[0]["unit"], "count": len(available), "total": len(rows),
            "unavailable": len(rows) - len(available),
            "sum": sum(available) if available else None,
            "mean": mean(available) if available else None,
            "min": min(available, default=None), "max": max(available, default=None),
            "sample_sd": stdev(available) if len(available) > 1 else None}


def summarize(samples):
    keys = sorted(set().union(*(sample.keys() for sample in samples)))
    result = {}
    for key in keys:
        unit = next(sample[key]["unit"] for sample in samples if key in sample)
        result[key] = spread([sample.get(key, {"unit": unit, "value": None}) for sample in samples])
    return result


def design_key(pair, omit=()):
    return tuple((key, pair[key]) for key in (
        "subject", "layer", "stratum", "scenario", "activity", "repeat", "horizon_s",
        "timing_origin", *CONTEXT, "aof_version", "aof_model", "aof_settings",
        "defender_version", "model", "harness", "settings",
    ) if key not in omit)


def settings_effects(pairs):
    by_design = defaultdict(dict)
    for pair in pairs:
        if pair["model"] not in ("none", "unreported"):
            by_design[design_key(pair, omit=("settings",))][pair["settings"]] = pair
    effects = defaultdict(list)
    for design, matches in by_design.items():
        group = tuple((key, value) for key, value in design if key != "repeat")
        for baseline, candidate in combinations(sorted(matches), 2):
            left, right = matches[baseline], matches[candidate]
            matching_service_support = all(
                service_support(right["arms"][arm]) == service_support(left["arms"][arm])
                for arm in ("control", "defense")
            )
            effects[(group, baseline, candidate)].append({
                "baseline_pair": left["id"], "candidate_pair": right["id"],
                "delta": run_deltas(right["arms"]["defense"], left["arms"]["defense"]),
                "paired_effect_change": deltas(right["delta"], left["delta"],
                                               matching_service_support=matching_service_support),
            })
    return [
        {"design": dict(design), "baseline": baseline, "candidate": candidate,
         "matches": matches, "defender_spread": summarize([m["delta"] for m in matches]),
         "paired_effect_spread": summarize([m["paired_effect_change"] for m in matches])}
        for (design, baseline, candidate), matches in effects.items()
    ]


def score(manifest, runs):
    require(type(manifest["schema_version"]) is int and manifest["schema_version"] == 1,
            "unsupported replay manifest version")
    kind = manifest["evidence_kind"]
    require(kind in ("synthetic", "approved"), "invalid evidence kind")
    identifier(manifest["source"])
    if kind == "approved":
        identifier(manifest["approval_source"])
    pairs = index(manifest["pairs"])
    require(pairs, "empty pair manifest")
    runs = index(runs)
    used = set()
    designs = set()
    fixed = set()
    scored = []
    for pair_id, pair in pairs.items():
        try:
            require(pair["subject"] in SUBJECTS, "unknown subject")
            integer(pair["repeat"], 1)
            integer(pair["horizon_s"], 1)
            for key, value in design_key(pair):
                if key not in ("repeat", "horizon_s"):
                    identifier(value)
            require(pair["activity"] in ("scenario", "legitimate"), "invalid activity")
            identifier(pair["source"])
            design = design_key(pair)
            require(design not in designs, "duplicate study design and repeat")
            designs.add(design)
            if pair["layer"] == "fixed":
                require(pair["stratum"] == "fixed", "fixed pair must use fixed stratum")
                fixed.add(tuple(pair[key] for key in FIXED))
            else:
                require(pair["layer"] == "rotating" and pair["stratum"] in STRATA, "invalid layer or stratum")
            if pair["layer"] == "fixed" or pair["activity"] == "legitimate" or pair["twin_id"] is not None:
                twin = pairs[pair["twin_id"]]
                require(twin["twin_id"] == pair_id and twin["activity"] != pair["activity"]
                        and design_key(twin, ("activity",)) == design_key(pair, ("activity",)),
                        "legitimate twin must match the study design and link reciprocally")
            arms = {}
            defender_producer = identifier(runs[pair["arms"]["defense"]]["defender_producer"])
            for arm in ("control", "defense"):
                run_id = pair["arms"][arm]
                run = runs[run_id]
                require(run_id not in used and run["pair_id"] == pair_id and run["arm"] == arm,
                        f"mismatched pair ID, reused run or wrong arm for {run_id!r}")
                require(run["evidence_kind"] == kind, "run evidence kind differs from manifest")
                used.add(run_id)
                arms[arm] = run_metrics(run, pair, arm, defender_producer)
            scored.append({**pair, "arms": arms,
                           "delta": run_deltas(arms["defense"], arms["control"])})
        except (KeyError, TypeError, ValueError, AttributeError) as error:
            raise ValueError(f"pair {pair_id!r}: {error}") from error
    require(len(fixed) <= 1, "fixed pairs must share seed, topology, AOF version, model and settings")
    require(used == runs.keys(), "dataset contains unpaired runs")

    subjects = []
    for subject in SUBJECTS:
        groups = defaultdict(list)
        selected = [pair for pair in scored if pair["subject"] == subject]
        for pair in selected:
            varying = pair["stratum"]
            omitted = {"repeat"}
            omitted.update({
                "seed": {"seed", "topology"}, "version": {"aof_version"},
            }.get(varying, {varying} if varying in CONTEXT else set()))
            groups[design_key(pair, omitted)].append(pair)
        subjects.append({"subject": subject, "groups": [
            {"design": dict(design), "pair_ids": [p["id"] for p in members],
             "pair_count": len(members), "paired_spread": summarize([p["delta"] for p in members]),
             "arm_spread": {arm: summarize([p["arms"][arm]["metrics"] for p in members])
                            for arm in ("control", "defense")}}
            for design, members in groups.items()
        ], "settings_effects": settings_effects(selected)})
    return {"schema_version": 1, "evidence_kind": kind, "source": manifest["source"],
            "approval_source": manifest.get("approval_source"), "subjects": subjects, "pairs": scored}


def replay(path):
    manifest_bytes = path.read_bytes()
    manifest = load(manifest_bytes)
    root = path.resolve().parent
    dataset = (root / manifest["dataset"]).resolve()
    require(dataset.is_relative_to(root), "dataset path must stay within manifest directory")
    raw = dataset.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    require(digest == manifest["dataset_sha256"], "dataset SHA-256 mismatch")
    return {**score(manifest, load(raw)), "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
            "dataset": manifest["dataset"], "dataset_sha256": digest}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    args = parser.parse_args()
    try:
        output = json.dumps(replay(args.manifest), indent=2, allow_nan=False)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError) as error:
        print(f"replay rejected: {error}", file=sys.stderr)
        return 2
    print(output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
