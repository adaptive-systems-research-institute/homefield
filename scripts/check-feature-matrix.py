"""Run the Homefield feature matrix serially and retain one log per build."""

import argparse
import os
import re
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CORE_COVERAGE = [sys.executable, str(ROOT / "scripts/check-core-coverage.py")]
ITEMS = tuple(f"l{item}" for item in range(1, 13))
# Named test cases, including assertions over several fixture rows in a
# single test. Match the names, so a skipped or renamed suite fails the run.
SUITES = (
    (
        "signed_admission_requires_both_thresholds_and_a_copy_rehearsal",
        "grant_list_null_unlock_retains_a1_and_the_whole_activation",
        "only_the_exact_signed_unlocked_version_is_supported",
        "demotion_is_scoped_durable_and_requires_separate_signed_lifts",
        "restart_keeps_the_renewed_deadline_and_live_intake_demotes_on_no_data",
        "reopening_completes_an_interrupted_demotion_before_deciding",
        "promotion_schema_rejects_unknown_fields_and_invalid_binding_shapes",
    ),
    (
        "rejection_requires_an_open_asking_decision_before_preparing_a_hold",
        "rejection_holds_only_the_reversed_pair_and_invalidates_queued_dispatch",
        "human_undo_hold_expires_and_leaves_independent_stricter_lock",
        "interrupted_hold_append_is_recovered_and_only_a_signer_can_lift_early",
        "absent_setting_and_automatic_lease_end_create_no_reversal_restrictions",
        "an_address_reversal_limits_only_the_original_address",
        "signed_defaults_lock_expires_while_its_defaults_remain_in_the_digest",
    ),
    (
        "proposed_truth_table_and_madrid_boundaries",
        "unavailable_schedule_fact_removes_only_its_grant_and_locks_still_lower",
        "proposed_schedule_crosswalk",
        "l3_schema_rejects_unknown_conditions_and_invalid_local_schedules",
        "l3_execution_reloads_the_required_facts_and_enforces_freshness",
    ),
    ("candidate_grant_masks_apply_only_to_authenticated_paths",),
    (
        "local_candidates_use_the_counted_set_and_independent_strength",
        "schema_accepts_only_optional_whole_percentages",
        "approval_pass_rechecks_the_floor",
        "source_floors_on_the_shared_isolation_case",
    ),
    ("proposed_position_cases", "outside_visibility_preserves_the_mechanical_block"),
    (
        "shadow_grant_respects_the_signed_authority_before_using_draft_scope",
        "layer_schema_requires_explicit_parent_and_rejects_defaults",
        "named_parent_requires_its_own_authority_and_a_complete_chain",
        "inherited_and_overlapping_ceilings_limit_the_same_grant_after_reopen",
        "stale_or_missing_membership_withholds_layer_raise_and_retains_ceiling",
        "quorum_counts_only_named_current_keys_of_one_authority",
        "unreadable_active_layer_refuses_before_request_validation_or_pause",
        "fleet_tightening_matches_the_kodeblue_fixture",
    ),
    (
        "proposals_stay_out_of_policy_and_either_signed_candidate_can_claim_the_id",
        "shadow_proposals_use_shadow_findings_and_stay_in_separate_review_storage",
    ),
    (
        "proposed_vectors_are_reported_separately_from_published_vectors",
        "both_exception_types_require_an_expiring_lease",
        "signed_confirmations_extend_both_exceptions_and_expiry_reopens_evaluation",
        "failed_or_unverified_undo_preserves_a_confirmed_disposition",
        "protected_closure_uses_a_signed_second_pass_and_keeps_its_observation",
    ),
    (
        "proposal_tool_pin_schema_is_closed_and_checks_required_fields",
        "proposal_tool_definition_changes_cover_all_projected_values",
        "proposal_withdrawal_survives_restart_and_replacement_requires_fresh_authority",
        "proposal_unreadable_definition_is_checked_again_at_effect_start",
        "proposal_unreadable_pin_withdraws_only_its_tool",
        "proposal_signed_successor_recovers_unreadable_predecessor_state",
    ),
    (
        "owned_registration_blocks_missing_stale_and_unowned_assets_and_reports_gaps",
        "first_party_replay_counts_visits_and_correlates_one_separate_contact",
        "contact_requires_assigned_source_and_current_registration",
        "decoy_lifecycle",
    ),
    (
        "proposed_l12_citation_vectors",
        "approval_pass_checks_the_citations_again",
        "externally_signed_spec_grant_activates_against_the_signed_catalog",
        "proposed_kodeblue_class_filter_vectors",
    ),
)
TOOL_ANSWER = "published_tool_definition_matches_canonical_bytes_and_hash"
DISABLED = {
    "l2": ("unsupported_l2_defaults_trigger_b6_before_request_and_pause",),
    "l3": ("disabled_l3_retains_signed_history_and_applies_b6_by_kind",),
    "l7": ("l7_layer_is_an_unsupported_policy_input_without_the_feature",),
    "l9": (
        "l9_fields_are_unreadable_in_their_containing_action_type",
        "disabled_l9_recovers_signed_history_and_refuses_unreadable_catalog",
    ),
    "l10": ("b6_tool_pin_is_unreadable_without_l10",),
    "l11": ("disabled_l11_recovers_signed_history_and_refuses_unreadable_catalog",),
    "l12": ("core_only_reopens_history_but_ignores_the_l12_grant",),
}
CORE_TEST_TARGETS = (
    "combined", "conditions", "conformance", "core_acceptance", "gate",
    "install", "reach", "read_only", "signatures",
    "l1_schema", "l8", "l10", "l11",
)


def configurations():
    yield "core", ()
    for item in ITEMS:
        yield item, (item,)
    yield "all", ITEMS
    for omitted in ITEMS:
        yield f"without-{omitted}", tuple(item for item in ITEMS if item != omitted)


def expected_tests(features):
    required = {
        "one_owner_bootstraps_checks_decides_and_preserves_a_stop_on_reinstall": 1,
        "disabled_inputs_retain_their_document_boundary": 1,
        "comparison_reports_semantic_differences_in_supplied_decisions": 1,
        "comparison_controls_use_an_actual_gate_decision": 1,
        "comparator_distinguishes_empty_lists_from_null": 1,
        "unsupported_policy_fields_have_unreadable_outcomes": 1,
        "promotion_and_activation_follow_the_build_capability": 1,
        "l4_fields_are_readable_only_with_the_feature": 1,
        "published_l8_illustration_is_distinct_from_appendix_a2": 1,
        "asset_schema_follows_l11_selection": 1,
        "action_schema_follows_l11_selection": 1,
        "finding_classes_is_an_l12_grant_field": 1,
        "filters_only_narrow_grants_and_timed_locks_own_the_ceiling": int(
            {"l2", "l4", "l5", "l6", "l12"}.issubset(features)
        ),
        "timed_layer_lock_expires_with_its_signed_layer_still_in_force": int(
            {"l2", "l7"}.issubset(features)
        ),
        "schedule_and_authenticated_origin_must_both_match": int(
            {"l3", "l4"}.issubset(features)
        ),
        "a_class_filtered_grant_keeps_the_disposition_lock_on_a_decoy": int(
            {"l9", "l11", "l12"}.issubset(features)
        ),
        TOOL_ANSWER: int("l10" in features),
    }
    for item, suite in zip(ITEMS, SUITES, strict=True):
        required.update(dict.fromkeys(suite, int(item in features)))
    for item, controls in DISABLED.items():
        required.update(dict.fromkeys(controls, int(item not in features)))
    return required


def check_suites(log, features):
    passed = Counter(
        name.rsplit("::", 1)[-1]
        for name in re.findall(
            r"^test ([\w:]+)(?: - should panic)? \.\.\. ok$", log, re.MULTILINE
        )
    )
    failures = [
        f"{test}: expected {count} passing cases, found {passed[test]}"
        for test, count in expected_tests(features).items()
        if passed[test] != count
    ]
    if failures:
        raise ValueError("\n".join(failures))


def test_configuration(cargo, target, log, features, core_tests):
    selection = ",".join(features)
    flags = ["--no-default-features"]
    if features == ITEMS:
        flags = ["--all-features"]
    elif selection:
        flags += ["--features", selection]
    # Exercise the full workspace at both endpoints. In the other builds,
    # execute the fixed coverage inventory plus the applicable Later suites.
    filters = []
    targets = []
    if features and features != ITEMS:
        filters = sorted(set(core_tests) | set(expected_tests(features)))
        selected = list(CORE_TEST_TARGETS)
        if "l4" in features or "l8" in features:
            selected.append("mcp")
        if "l9" in features:
            selected.append("dispositions")
        if "l12" in features:
            selected.append("translation")
        targets = ["--lib", *(arg for name in selected for arg in ("--test", name))]
    env = os.environ | {
        "CARGO_TARGET_DIR": str(target),
        "CARGO_INCREMENTAL": "0",
        "CARGO_PROFILE_DEV_DEBUG": "0",
        "HOMEFIELD_MATRIX_CHILD": "1",
        "HOMEFIELD_MATRIX_FEATURES": selection,
    }
    with log.open("w") as output:
        process = subprocess.run(
            [cargo, "test", "--locked", "--workspace", "--jobs", "4", *flags, *targets,
             "--", "--test-threads=2", *filters],
            cwd=ROOT, env=env, stdout=output, stderr=subprocess.STDOUT,
        )
    if process.returncode:
        raise ValueError("\n".join(log.read_text().splitlines()[-40:]))
    subprocess.run(
        [*CORE_COVERAGE, str(log)],
        cwd=ROOT, check=True,
    )
    check_suites(log.read_text(), features)
    subprocess.run(
        [cargo, "clean", "-p", "homefield"], cwd=ROOT, env=env, check=True,
        stdout=subprocess.DEVNULL,
    )


def run_matrix(cargo, target, logs, rows):
    core_tests = subprocess.check_output(
        [*CORE_COVERAGE, "--list-tests"], cwd=ROOT, text=True
    ).splitlines()

    for name, features in rows:
        log = logs / f"{name}.log"
        print(f"Running {name} ({log})", flush=True)
        try:
            test_configuration(cargo, target, log, features, core_tests)
        except (subprocess.CalledProcessError, ValueError) as error:
            raise SystemExit(f"{name} failed ({log})\n{error}") from error
        suites = " ".join(
            f"{item.upper()}={len(suite)}" for item, suite in zip(ITEMS, SUITES, strict=True)
            if item in features
        )
        additions = ",".join(item.upper() for item in features)
        answers = 11 + ("l10" in features)
        print(
            f"{name}: supported_additions=[{additions}] B.4={answers}/{answers}"
            f" Later tests [{suites}]",
            flush=True,
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--logs", required=True, type=Path, help="new directory for evidence logs")
    parser.add_argument("--cargo", default=os.environ.get("CARGO", "cargo"))
    arguments = parser.parse_args()
    logs = arguments.logs.resolve()
    logs.mkdir(parents=True, exist_ok=False)
    scratch = ROOT / "target"
    scratch.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="feature-matrix-", dir=scratch) as target:
        run_matrix(arguments.cargo, target, logs, configurations())


if __name__ == "__main__":
    main()
