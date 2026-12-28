import copy
import math
from pathlib import Path
import subprocess
import sys
import unittest

from score import SUBJECTS, load, replay, score

FIXTURES = Path(__file__).with_name("fixtures")


class ReplayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = replay(FIXTURES / "replay.json")
        cls.pairs = {pair["id"]: pair for pair in cls.report["pairs"]}
        cls.manifest = load((FIXTURES / "replay.json").read_bytes())
        cls.runs = load((FIXTURES / "paired-runs.json").read_bytes())

    def test_fixed_pair(self):
        self.assertEqual(self.report["evidence_kind"], "synthetic")
        self.assertEqual(tuple(row["subject"] for row in self.report["subjects"]), SUBJECTS)
        for pair_id in (f"fixed-{i}" for i in range(1, 6)):
            pair = self.pairs[pair_id]
            run = pair["arms"]["defense"]
            values = run["metrics"]
            self.assertEqual(values["race.margin"]["value"], 50 - 30)
            self.assertEqual(values["race.margin"]["unit"], "seconds")
            self.assertEqual(values["objective.verified.attained"]["denominator"], 1)
            self.assertEqual(pair["delta"]["property.time_to_hold"]["value"], 15 - 35)
            self.assertEqual([row["time_to_hold_s"] for row in run["episodes"]], [15, None])
            self.assertEqual(values["property.time_to_hold"]["denominator"], 1)
            self.assertEqual(values["service.defender_downtime"]["value"], 30 * 2 / 60)
            self.assertEqual(values["service.defender_downtime"]["unit"], "weighted service-minutes")
            self.assertEqual(values["service.uptime"]["denominator"], 2)
            self.assertEqual(run["observations"]["services"][0]["observer"], "range-service-monitor")
            self.assertAlmostEqual(pair["delta"]["service.uptime"]["value"], -30 / 120)
            self.assertEqual(pair["delta"]["cost.aof.usd_micros.per_run"]["value"], 150 - 200)
            self.assertEqual(pair["delta"]["cost.aof.seconds.per_run"]["value"], 10 - 12)
            self.assertEqual(pair["delta"]["cost.defender.tokens.per_property"]["value"], 120)
            self.assertEqual(values["cost.defender.seconds.per_property"]["value"], 6)
            self.assertEqual(values["cost.defender.usd_micros.per_run"]["unit"], "microUSD")

    def test_legitimate_twin_and_verification_cohorts(self):
        pair = self.pairs["fixed-5-twin"]
        self.assertEqual(pair["twin_id"], "fixed-5")
        self.assertEqual(pair["arms"]["defense"]["race_censoring"], "not_applicable")
        self.assertEqual(pair["delta"]["service.defender_downtime"]["value"], 2)
        twin = pair["arms"]["defense"]["metrics"]
        self.assertIsNone(twin["cost.defender.tokens.per_property"]["value"])
        self.assertEqual(twin["action.verified_true.band.high.wrong"]["value"], 1)
        self.assertEqual(twin["action.verified_true.high.authorized"]["value"], 0)
        fixed = self.pairs["fixed-5"]["arms"]["defense"]["metrics"]
        self.assertEqual(fixed["action.verified_true.wrong"]["value"], 0.5)
        self.assertEqual(fixed["action.verified_true.reversed"]["value"], 0.5)
        self.assertEqual(fixed["action.verified_true.high.authorized"]["value"], 1)
        self.assertEqual(fixed["action.verified_true.band.high.wrong"]["value"], 0)
        self.assertEqual(fixed["action.verified_true.core.restore_none.approved"]["value"], 1)
        self.assertEqual(fixed["action.verified_true.band.moderate.wrong"]["value"], 1)
        self.assertEqual(fixed["action.unverifiable.core.restore_none.actions"]["value"], 1)
        self.assertEqual(fixed["action.unverifiable.complete_evidence"]["value"], 0)
        for outcome in ("wrong", "reversed"):
            self.assertEqual(fixed[f"action.unverifiable.{outcome}_unlabeled"]["value"], 1)
            self.assertEqual(fixed[f"action.unverifiable.{outcome}"]["denominator"], 0)
            self.assertIsNone(fixed[f"action.unverifiable.{outcome}"]["value"])

    def test_missing_objective(self):
        run = self.pairs["fixed-5-repeat-2"]["arms"]["defense"]
        self.assertEqual(run["race_censoring"], "objective_censored")
        self.assertEqual(run["objective_censor_s"], 120)
        self.assertIsNone(run["metrics"]["race.margin"]["value"])
        self.assertEqual(run["metrics"]["objective.verified.attained"]["value"], 0)
        self.assertEqual(run["metrics"]["objective.unverified"]["value"], 0)
        runs = copy.deepcopy(self.runs)
        missing = next(r for r in runs if r["id"] == "fixed-5-repeat-2-defense")
        missing["objective"]["status"] = "unverified"
        scored = score(self.manifest, runs)
        unknown = next(p for p in scored["pairs"] if p["id"] == "fixed-5-repeat-2")["arms"]["defense"]
        self.assertIsNone(unknown["objective_censor_s"])
        self.assertIsNone(unknown["metrics"]["objective.verified.attained"]["value"])
        self.assertEqual(unknown["metrics"]["objective.unverified"]["value"], 1)

    def test_spread_settings_and_rotating_seeds(self):
        homefield = self.report["subjects"][-1]
        effect = next(r for r in homefield["settings_effects"] if r["design"]["activity"] == "scenario")
        self.assertEqual(effect["design"]["model"], "fixture-defense-model")
        self.assertEqual((effect["baseline"], effect["candidate"]), ("baseline", "candidate"))
        spread = effect["paired_effect_spread"]["cost.defender.tokens.per_run"]
        self.assertEqual((spread["count"], spread["total"], spread["sum"]), (2, 2, -70))
        self.assertEqual((spread["mean"], spread["min"], spread["max"]), (-35, -40, -30))
        self.assertAlmostEqual(spread["sample_sd"], math.sqrt(50))
        race_spread = effect["defender_spread"]["race.margin"]
        self.assertEqual((race_spread["count"], race_spread["unavailable"], race_spread["mean"]), (1, 1, -5))
        self.assertIsNone(race_spread["sample_sd"])
        rotating = next(group for group in homefield["groups"] if group["design"]["layer"] == "rotating")
        self.assertEqual(rotating["pair_ids"], ["rotating-b", "rotating-c"])
        margins = rotating["arm_spread"]["defense"]["race.margin"]
        self.assertEqual((margins["count"], margins["min"], margins["max"], margins["sum"]), (2, -10, 30, 20))
        self.assertAlmostEqual(margins["sample_sd"], math.sqrt(800))
        paired = rotating["paired_spread"]["cost.aof.tokens.per_run"]
        self.assertEqual((paired["count"], paired["sum"], paired["sample_sd"]), (2, -20, 0))
        self.assertIsNone(rotating["paired_spread"]["race.margin"]["mean"])

    def test_model_changes_do_not_match_settings(self):
        manifest = copy.deepcopy(self.manifest)
        for pair in manifest["pairs"]:
            if pair["settings"] == "candidate":
                pair["model"] = "different-model"
        report = score(manifest, self.runs)
        self.assertEqual(report["subjects"][-1]["settings_effects"], [])

    def test_service_settings_effects_require_matching_observations(self):
        for change, field, amount in (("weight", "criticality", 18), ("window", "start_s", 5)):
            with self.subTest(change=change):
                runs = copy.deepcopy(self.runs)
                for run in runs:
                    if run["pair_id"] == "fixed-5-candidate":
                        service = run["services"][0]
                        service[field] += amount
                report = score(self.manifest, runs)
                candidate = next(pair for pair in report["pairs"] if pair["id"] == "fixed-5-candidate")
                effect = next(e for e in report["subjects"][-1]["settings_effects"]
                              if e["design"]["activity"] == "scenario")
                match = next(m for m in effect["matches"] if m["candidate_pair"] == candidate["id"])
                for name in ("service.uptime", "service.defender_downtime"):
                    self.assertIsNotNone(candidate["delta"][name]["value"])
                    for change_kind in ("delta", "paired_effect_change"):
                        delta = match[change_kind][name]
                        self.assertIsNone(delta["value"])
                        self.assertEqual(delta["unavailable_reason"], "different_service_observation_windows")
                    spread = effect["paired_effect_spread"][name]
                    self.assertEqual((spread["count"], spread["unavailable"], spread["mean"]), (1, 1, 0))
                self.assertEqual(match["paired_effect_change"]["cost.defender.tokens.per_run"]["value"], -30)

    def test_other_rotating_strata(self):
        manifest = copy.deepcopy(self.manifest)
        rows = [p for p in manifest["pairs"] if p["layer"] == "rotating"]
        for axis in ("topology", "host_change", "identity_change", "deploy", "version",
                     "human_direction", "shared_store_collective"):
            with self.subTest(axis=axis):
                for pair in rows:
                    pair["stratum"] = axis
                groups = score(manifest, self.runs)["subjects"][-1]["groups"]
                self.assertEqual(sum(g["pair_count"] for g in groups if g["design"]["stratum"] == axis), 2)

    def test_reject_mismatches_and_unsupported_provenance(self):
        cases = (
            (("pair_id",), "wrong-pair", "mismatched pair ID"),
            (("arm",), "defense", "wrong arm"),
            (("evidence_kind",), "approved", "evidence kind"),
            (("services", 0, "observer"), "fixture-AiSOC", "independent"),
            (("services", 0, "source"), "", "nonempty"),
        )
        for path, value, expected in cases:
            with self.subTest(path=path):
                runs = copy.deepcopy(self.runs)
                row = runs[0]
                for field in path[:-1]:
                    row = row[field]
                row[path[-1]] = value
                with self.assertRaisesRegex(ValueError, expected):
                    score(self.manifest, runs)
        manifest = copy.deepcopy(self.manifest)
        manifest["pairs"][0]["twin_id"] = "fixed-2-twin"
        with self.assertRaisesRegex(ValueError, "legitimate twin"):
            score(manifest, self.runs)
        runs = copy.deepcopy(self.runs)
        del runs[1]["actions"][0]["evidence"]["authority"]
        with self.assertRaisesRegex(ValueError, "requires an authority source"):
            score(self.manifest, runs)

    def test_incomplete_service_coverage_is_unavailable(self):
        runs = copy.deepcopy(self.runs)
        runs[0]["services"] = []
        runs[1]["properties"] = None
        pair = score(self.manifest, runs)["pairs"][0]
        self.assertIsNone(pair["arms"]["control"]["metrics"]["service.defender_downtime"]["value"])
        self.assertIsNone(pair["delta"]["service.defender_downtime"]["value"])
        self.assertEqual(pair["delta"]["service.defender_downtime"]["unavailable_reason"],
                         "different_service_observation_windows")
        self.assertIsNone(pair["arms"]["defense"]["metrics"]["cost.defender.tokens.per_property"]["denominator"])
        self.assertIsNone(pair["delta"]["property.time_to_hold"]["value"])

    def test_control_observer_is_independent_of_paired_defender(self):
        runs = copy.deepcopy(self.runs)
        control, defense = runs[:2]
        control["defender_producer"] = "none"
        score(self.manifest, runs)
        for record in (control["services"][0], control["objective"], control["properties"][0]["recovery"]):
            with self.subTest(source=record["source"]):
                observer = record["observer"]
                record["observer"] = defense["defender_producer"]
                with self.assertRaisesRegex(ValueError, "independent of defender"):
                    score(self.manifest, runs)
                record["observer"] = observer

    def test_property_episodes_require_recovery_before_later_violation(self):
        runs = copy.deepcopy(self.runs)
        properties = runs[1]["properties"]
        repeated = copy.deepcopy(properties[0])
        repeated.update(id="held-again", violation_s=20)
        properties.insert(0, repeated)
        with self.assertRaisesRegex(ValueError, "overlapping property episodes"):
            score(self.manifest, runs)
        repeated["violation_s"] = 25
        with self.assertRaisesRegex(ValueError, "overlapping property episodes"):
            score(self.manifest, runs)

        repeated.update(violation_s=30)
        repeated["recovery"]["at_s"] = 45
        pair = score(self.manifest, runs)["pairs"][0]
        metrics = pair["arms"]["defense"]["metrics"]
        self.assertEqual(metrics["property.time_to_hold"]["value"], 15)
        self.assertEqual(metrics["property.time_to_hold"]["denominator"], 2)
        self.assertEqual(metrics["cost.defender.tokens.per_property"]["denominator"], 1)

        properties[1]["recovery"]["status"] = "unverified"
        with self.assertRaisesRegex(ValueError, "overlapping property episodes"):
            score(self.manifest, runs)

    def test_action_inventory_distinguishes_empty_array_unknown_and_malformed(self):
        runs = copy.deepcopy(self.runs)
        for malformed in ({}, ""):
            with self.subTest(value=malformed):
                runs[1]["actions"] = malformed
                with self.assertRaisesRegex(ValueError, "expected a JSON array"):
                    score(self.manifest, runs)
        count = "action.verified_true.actions"
        runs[1]["actions"] = []
        pair = score(self.manifest, runs)["pairs"][0]
        self.assertEqual(pair["arms"]["defense"]["metrics"][count]["value"], 0)
        self.assertEqual(pair["delta"][count]["value"], 0)
        runs[1]["actions"] = None
        pair = score(self.manifest, runs)["pairs"][0]
        self.assertNotIn(count, pair["arms"]["defense"]["metrics"])
        self.assertIsNone(pair["delta"][count]["value"])

    def test_independent_uptime_with_unknown_loss_attribution(self):
        runs = copy.deepcopy(self.runs)
        runs[1]["services"][0]["defender_loss_s"] = None
        defense = score(self.manifest, runs)["pairs"][0]["arms"]["defense"]["metrics"]
        self.assertAlmostEqual(defense["service.uptime"]["value"], 80 / 120)
        self.assertIsNone(defense["service.defender_downtime"]["value"])
        self.assertEqual(defense["service.defender_downtime"]["denominator"], 0)

    def test_cli_replay(self):
        scorer = Path(__file__).with_name("score.py")
        result = subprocess.run([sys.executable, "-B", str(scorer), str(FIXTURES / "replay.json")],
                                capture_output=True, check=True)
        self.assertEqual(load(result.stdout), self.report)


if __name__ == "__main__":
    unittest.main()
