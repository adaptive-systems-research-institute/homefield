# Homefield acceptance map

[Milestones](milestones.md) · [Manifest](task-package.yaml) · [Open questions](spec-questions.md)

The [pin](../../adf-spec.toml) selects ADF `0.1.1` at `e748909b4c01e3f993c0ad69c86b114f488f4870fcb38e99be75fd9e69f1d93d`. Documents carry `adf/0.1`. Run `scripts/fetch-spec.sh` from the checkout root to resolve the local links. Keep the fetched tree read-only. [The architecture](../implementation/architecture.md) describes the upstream issue, vector and pin procedure.

## Known answers

[TASK-002](002-core-documents.md) reads all 17 Appendix A examples for 14 kinds and the twelve fixtures in [hashes.yaml](../../.adf-spec/spec/conformance/hashes.yaml). [TASK-003](003-canonical-signatures.md) checks the eleven B.4 cases and [TASK-059](059-tool-pins.md) checks the L10 tool definition. For each case, compare both the exact canonical string and SHA-256 of its UTF-8 bytes twice. Report local signature tests separately. The pin supplies no signature test key.

| Published name | What the answer checks |
|---|---|
| `grant` | Omit root `state` and `signatures`, preserve signers and expiry instant |
| `property` | Preserve null, escaped quotation marks and Unicode in São Paulo |
| `restriction` | Hash the complete restriction including issuer and time |
| `request` | Hash only `action_type`, `target`, `arguments` and `findings` as supplied |
| `approval` | Omit root `signature`, keep decision and request hashes, approver, answer and time |
| `policy-digest` | Sort member hash strings and hash their canonical JSON list |
| `decision` | Include the unique decision ID, all empty lists and nulls |
| `decision-same-second` | Only the ID differs from `decision`, and the digest must differ |
| `evidence-approved` | Omit the record signature, retain the embedded approval signature exactly as supplied |
| `evidence-ended-left` | Hash an `ended` record with the eight common fields plus only `result: left` and `verified: true`. Omit the root signature from the canonical bytes. |
| `tool-definition` | L10 only. Hash `name`, `description` and `inputSchema` without omissions, including the nested `state` property |
| `policy-digest-membership` | Verify inclusion and exclusion across 15 examples, then hash the six in-force members in sorted order |

The fixture wrapper shares an approval through a YAML alias. Resolve it only in the test reader. Standalone Appendix A documents still reject anchors. Embedded signatures, including the abbreviated string in the fixture, are part of the record bytes.

## First cases

The release contains [49 core vectors](../../.adf-spec/spec/conformance/README.md#the-vectors) and [12 known answers](../../.adf-spec/spec/conformance/hashes.yaml) split as [eleven core and one L10](#known-answers). The [27 cases without a vector](../../.adf-spec/spec/conformance/README.md#cases-with-no-vector-yet) run as [Homefield tests](#homefield-tests). Report these three inventories separately.

[TASK-005](005-vector-reader.md) reads the unmodified catalog, defaults, grant state, estate, findings, request, pause, counts, rechecks and clock. The runner supplies a readable signer list and writable ledger for these omitted components. Only an explicit `unreadable` signals a failed read. Present `defaults: unreadable` to the gate as a read failure on the two indicated cases. [TASK-071](071-approval-pass.md) handles the five second passes. Their `state.asking_decision` holds the asking hash and `state.approvals` holds the answers. The asking document is absent. Assume valid signatures, approval-capable keys and timeliness only in the vector harness. Check each answer against both hashes and the current approver list and quorum for the recomputed band.

[TASK-013](013-core-vectors.md) runs all 49 through the gate without Later features. Compare every field in `expected` except `id`, `request_hash`, `policy_digest`, `compiled_digest`, `decided` and `reasons`. Treat omitted result fields as null. Compare `raised_by`, `lowered_by`, `errors` and `approvals` as sets. For refusals compare only `outcome`, `autonomy` and `refusal`. Validate complete A.4 output independently. For `policy_unreadable` check both digests are null and evaluation stops before step 1. The successful second pass must match its counted approval hash. All other published cases have `approvals: []`.

For the per-case report, run `cargo test --locked --no-default-features --test conformance published_core_decisions -- --nocapture`. Each passing row gives the published ID, pass, outcome, autonomy, refusal and result. The suite requires 44 first passes, five second passes and 49 distinct decision IDs. Run the eleven B.4 answers separately with `cargo test --locked --no-default-features --lib eleven_core_known_answers_match_exact_bytes_and_digests_twice`.

| Published file | Strength and band | Outcome, level or refusal, and lease if declared | Related tasks |
|---|---|---|---|
| [ban-unregistered-address](../../.adf-spec/spec/conformance/core/ban-unregistered-address.yaml) | mechanical, low | allow · A3 · 10m | 007, 043 |
| [block-registered-partner-address](../../.adf-spec/spec/conformance/core/block-registered-partner-address.yaml) | mechanical, moderate | require_approval · A1 · 10m | 007, 011, 043 |
| [block-registered-partner-address-unprotected](../../.adf-spec/spec/conformance/core/block-registered-partner-address-unprotected.yaml) | mechanical, moderate | allow · A2 · 10m | 007, 043 |
| [revoke-public-credential](../../.adf-spec/spec/conformance/core/revoke-public-credential.yaml) | mechanical, low | allow · A3 | 009, 046 |
| [revoke-public-credential-critical-dependent](../../.adf-spec/spec/conformance/core/revoke-public-credential-critical-dependent.yaml) | mechanical, high | require_approval · A1 | 007, 046 |
| [revoke-public-credential-corroborated](../../.adf-spec/spec/conformance/core/revoke-public-credential-corroborated.yaml) | corroborated, moderate | require_approval · A1 | 009, 046 |
| [isolate-workstation-corroborated](../../.adf-spec/spec/conformance/core/isolate-workstation-corroborated.yaml) | corroborated, moderate | allow · A2 · 1h | 045 |
| [isolate-workstation-single](../../.adf-spec/spec/conformance/core/isolate-workstation-single.yaml) | single, moderate | require_approval · A1 · 1h | 045 |
| [isolate-workstation-mechanical](../../.adf-spec/spec/conformance/core/isolate-workstation-mechanical.yaml) | mechanical, low | allow · A3 · 1h | 009, 045 |
| [isolate-critical-host](../../.adf-spec/spec/conformance/core/isolate-critical-host.yaml) | corroborated, high | require_approval · A1 · 1h | 045 |
| [rebuild-host-single](../../.adf-spec/spec/conformance/core/rebuild-host-single.yaml) | single, high | advise · A0 | 047 |
| [rebuild-lab-host-under-high-band-grant](../../.adf-spec/spec/conformance/core/rebuild-lab-host-under-high-band-grant.yaml) | corroborated, high | allow · A3 | 010, 047 |
| [rebuild-lab-host-grant-without-highest-band](../../.adf-spec/spec/conformance/core/rebuild-lab-host-grant-without-highest-band.yaml) | corroborated, high | require_approval · A1 | 010, 047 |
| [rebuild-lab-host-high-band-locked](../../.adf-spec/spec/conformance/core/rebuild-lab-host-high-band-locked.yaml) | corroborated, high | require_approval · A1 | 012, 047 |
| [two-grants-highest-level](../../.adf-spec/spec/conformance/core/two-grants-highest-level.yaml) | single, moderate | allow · A3 · 1h | 010, 011 |
| [grant-needs-strength-above-low-band](../../.adf-spec/spec/conformance/core/grant-needs-strength-above-low-band.yaml) | single, moderate | require_approval · A1 · 1h | 010 |
| [expired-grant-ignored](../../.adf-spec/spec/conformance/core/expired-grant-ignored.yaml) | single, moderate | require_approval · A1 · 1h | 010, 016 |
| [grant-scope-reads-missing-fact](../../.adf-spec/spec/conformance/core/grant-scope-reads-missing-fact.yaml) | single, moderate | require_approval · A1 · 1h | 006, 011 |
| [protected-rule-reads-missing-fact](../../.adf-spec/spec/conformance/core/protected-rule-reads-missing-fact.yaml) | corroborated, moderate | require_approval · A1 · 1h | 006, 011 |
| [rate-limit-reached](../../.adf-spec/spec/conformance/core/rate-limit-reached.yaml) | corroborated, moderate | require_approval · A1 · 1h | 039 |
| [rate-limit-count-unreadable](../../.adf-spec/spec/conformance/core/rate-limit-count-unreadable.yaml) | corroborated, moderate | require_approval · A1 · 1h | 039 |
| [pause-switch-on](../../.adf-spec/spec/conformance/core/pause-switch-on.yaml) | No computation reported | advise · A0 | 011, 016 |
| [pause-switch-unreadable](../../.adf-spec/spec/conformance/core/pause-switch-unreadable.yaml) | No computation reported | advise · A0 | 011, 039 |
| [unknown-action-type](../../.adf-spec/spec/conformance/core/unknown-action-type.yaml) | No computation reported | refuse · unknown_action_type | 004, 011 |
| [invalid-request-while-paused](../../.adf-spec/spec/conformance/core/invalid-request-while-paused.yaml) | No computation reported | refuse · unknown_action_type | 011 |
| [defaults-unreadable-while-paused](../../.adf-spec/spec/conformance/core/defaults-unreadable-while-paused.yaml) | No computation reported | refuse · policy_unreadable | 005, 011, 013 |
| [invalid-request-while-defaults-unreadable](../../.adf-spec/spec/conformance/core/invalid-request-while-defaults-unreadable.yaml) | No computation reported | refuse · policy_unreadable | 005, 011, 013 |
| [precondition-false](../../.adf-spec/spec/conformance/core/precondition-false.yaml) | No computation reported | refuse · precondition | 006, 011 |
| [target-not-in-map](../../.adf-spec/spec/conformance/core/target-not-in-map.yaml) | No computation reported | refuse · precondition | 007, 011 |
| [facts-do-not-conform](../../.adf-spec/spec/conformance/core/facts-do-not-conform.yaml) | No computation reported | refuse · facts | 006, 011 |
| [dependent-not-in-map](../../.adf-spec/spec/conformance/core/dependent-not-in-map.yaml) | corroborated, high | require_approval · A1 · 1h | 007, 010 |
| [stale-asset-record](../../.adf-spec/spec/conformance/core/stale-asset-record.yaml) | corroborated, high | require_approval · A1 · 1h | 007, 009, 017 |
| [recheck-gives-no-answer](../../.adf-spec/spec/conformance/core/recheck-gives-no-answer.yaml) | single, low | allow · A2 · 10m | 008, 018 |
| [finding-about-another-subject](../../.adf-spec/spec/conformance/core/finding-about-another-subject.yaml) | single, moderate | require_approval · A1 · 1h | 008 |
| [sources-share-an-upstream](../../.adf-spec/spec/conformance/core/sources-share-an-upstream.yaml) | single, moderate | require_approval · A1 · 1h | 008, 017 |
| [read-on-critical-host](../../.adf-spec/spec/conformance/core/read-on-critical-host.yaml) | single, low | allow · A2 | 009, 010 |
| [count-argument-widens-reach](../../.adf-spec/spec/conformance/core/count-argument-widens-reach.yaml) | single, high | advise · A0 | 007, 009 |
| [approved-request-allowed](../../.adf-spec/spec/conformance/core/approved-request-allowed.yaml) | single, moderate | allow · A1 · 1h | 011, 071, 036 |
| [approved-request-approver-no-longer-named](../../.adf-spec/spec/conformance/core/approved-request-approver-no-longer-named.yaml) | single, moderate | require_approval · A1 · 1h | 071, 036 |
| [approved-request-more-approvals-now-needed](../../.adf-spec/spec/conformance/core/approved-request-more-approvals-now-needed.yaml) | single, moderate | require_approval · A1 · 1h | 071, 036 |
| [approved-request-while-paused](../../.adf-spec/spec/conformance/core/approved-request-while-paused.yaml) | No computation reported | advise · A0 | 011, 071 |
| [approval-names-another-decision](../../.adf-spec/spec/conformance/core/approval-names-another-decision.yaml) | single, moderate | require_approval · A1 · 1h | 071, 036 |
| [fact-named-like-a-field](../../.adf-spec/spec/conformance/core/fact-named-like-a-field.yaml) | No computation reported | refuse · facts | 002, 006, 017 |
| [declared-argument-missing](../../.adf-spec/spec/conformance/core/declared-argument-missing.yaml) | No computation reported | refuse · invalid_request | 004, 011 |
| [count-argument-negative](../../.adf-spec/spec/conformance/core/count-argument-negative.yaml) | No computation reported | refuse · invalid_request | 004, 011 |
| [argument-asset-not-in-map](../../.adf-spec/spec/conformance/core/argument-asset-not-in-map.yaml) | No computation reported | refuse · facts | 007, 011 |
| [argument-asset-not-in-map-while-paused](../../.adf-spec/spec/conformance/core/argument-asset-not-in-map-while-paused.yaml) | No computation reported | advise · A0 | 007, 011 |
| [upstream-source-record-stale](../../.adf-spec/spec/conformance/core/upstream-source-record-stale.yaml) | single, moderate | require_approval · A1 · 1h | 008, 017 |
| [finding-about-a-property](../../.adf-spec/spec/conformance/core/finding-about-a-property.yaml) | single, moderate | require_approval · A1 · 1h | 008, 019 |

## Homefield tests

The 27 groups follow [Cases with no vector yet](../../.adf-spec/spec/conformance/README.md#cases-with-no-vector-yet) in source order. The table records implemented tests and the tasks that own the remaining lifecycle checks. TASK-049 requires all 27 groups. The one-owner path uses shipped defaults. Separate fixtures exercise higher thresholds.

The [core qualification inventory](../../tests/fixtures/core-coverage.tsv) uses the H group numbers below and numbers the B.6 rows in source order. The workspace job requires a passing result from every mapped test. [Reproduction commands and operator guide](../implementation/core-qualification.md)

| Group | Setup and required observation | Tasks | Tests and remaining coverage |
|---|---|---|---|
| H01 | Invalid signature or grant tampering gives no permission | 003, 016 | `signatures_bind_canonical_bytes_namespace_and_key_role` (signature checks) |
| H02 | With enough named signers but too few valid signatures, the grant stays proposed | 003, 016 | `grant_quorum_uses_signed_names_roles_and_distinct_people` (quorum) |
| H03 | A signature from a rules signer outside the grant's `signers` list does not count | 003, 016 | `grant_quorum_uses_signed_names_roles_and_distinct_people` (named signers) |
| H04 | A grant naming fewer people than `signatures_needed` stays proposed. Expanding the list requires a new grant ID. | 003, 010, 016 | `grant_quorum_uses_signed_names_roles_and_distinct_people` (quorum). TASK-016 owns ID lifecycle. |
| H05 | Resubmit identical canonical content to accumulate signatures. Recheck against current policy and activate only on quorum and passing lock checks. | 012, 016 | `unwitnessable_protection_and_schema_failure_keep_grant_proposed` (candidate check). TASK-016 owns resubmission. |
| H06 | Refuse different content under a held ID in every grant state | 016 | TASK-016 grant lifecycle |
| H07 | Unsigned input leaves an unused grant ID free | 016 | TASK-016 grant lifecycle |
| H08 | Verify the first signer list with the installing person's included key and signature | 003, 016, 021 | `bootstrap_and_rotation_use_installer_and_pre_change_authority` |
| H09 | Reject activation when a fallback target differs or an argument is missing or differently typed. Test changes at either end. | 004, 012, 016, 037 | `replacing_either_fallback_endpoint_revalidates_the_whole_contract` and `fallback_changes_are_checked_in_both_directions_against_the_current_revision` |
| H10 | Stale or wrong `replaces` preserves the active document | 016 | `signed_fallback_subset_and_revision_race` (stale receipt). TASK-016 owns active versions. |
| H11 | A lock or protection without a matching witness rejects its document | 012, 016 | `unwitnessable_protection_and_schema_failure_keep_grant_proposed` |
| H12 | An unreadable catalog or signer list gives `policy_unreadable` before step 1 even during pause. The two defaults cases run as published vectors. | 011, 016, 071 | `unreadable_policy_precedes_validation_pause_and_estate` and `mandatory_reads_and_early_exits_take_precedence_over_approval` |
| H13 | Unwritable ledger refuses state changes before issuance | 014, 042 | `pause_validation_schema_and_ledger_fail_closed` and `write_and_sync_failures_prevent_effects`. TASK-042 owns live execution. |
| H14 | A rejection ends the request without fallback | 036, 037 | `rejection_and_timely_quorum_never_schedule_a_fallback` |
| H15 | Below quorum without rejection at expiry, request the named fallback once. Copy target, findings and exactly the values of the fallback's declared arguments by name. Never follow a second fallback. | 037 | `partial_vote_expires_at_boundary_and_fallback_recovers_once`, `mutually_referring_fallbacks_stop_after_the_first_timeout` and `empty_subset_uses_current_pause_protection_grants_and_estate` |
| H16 | Identical requests in one second have distinct decision IDs and hashes. Approve, execute and count them separately. | 011, 014, 071, 036, 039, 042 | `concurrent_passes_in_one_second_have_distinct_ordered_ids` and `parallel_targets_and_same_second_approvals_share_the_estate_count` (serialized decisions, approvals and execution evidence). TASK-042 owns adapter dispatch. |
| H17 | Refuse execution at and after `valid_until`. Credentials expire no later. | 040, 042 | TASK-040 and TASK-042 credential and execution expiry |
| H18 | Person-approved action at the limit executes and counts once | 039, 042, 044 | `current_grant_and_reached_limit_both_allow_at_a1_with_approvals` and `parallel_targets_and_same_second_approvals_share_the_estate_count`. TASK-042 and TASK-044 own dispatch and range verification. |
| H19 | Execution exactly one hour ago is out. One second newer is in. | 039 | `accounting_survives_restart_and_uses_the_exclusive_hour_boundary` |
| H20 | A shadow allow affects only its evaluation's count, as carried out at decision time | 024, 028, 039 | `shadow_rates_follow_each_run_and_leave_the_live_history_unchanged` |
| H21 | A short undo window triggers the confirm-or-undo prompt at execution | 041, 044 | TASK-041 and TASK-044 undo confirmation |
| H22 | Lease ends during pause under the original decision without approval, new decision or count | 039, 041, 044 | `pause_discards_pending_allows_but_the_lease_end_never_takes_a_slot` (ledger accounting). TASK-041 and TASK-044 own lease expiry and range verification. |
| H23 | At least one attribute differs at expiry from the value the action set, regardless of who changed it. Skip undo and record `ended` with `result: left` and `verified: true`. The action ends and no notice is required. | 014, 041, 044 | `evidence-ended-left` (B.4 hash) and `all_transitions_round_trip_and_link_to_durable_authority` (record). TASK-041 and TASK-044 own expiry and range behavior. |
| H24 | All attributes listed in `state_before` still have the values the action set, even after an edit. Run the undo and verify it with the undo type's condition. | 041, 042, 044 | TASK-041, TASK-042 and TASK-044 undo and verification |
| H25 | Unreadable target state at expiry. Skip undo and record `ended` with `result: failed` and `verified: unverifiable`. The action remains in force. Notify the band's approvers. | 014, 041, 044 | `all_transitions_round_trip_and_link_to_durable_authority` (record). TASK-041 and TASK-044 own expiry and notification. |
| H26 | Restriction pauses a grant. A signed lift restores its applicability if otherwise eligible. | 016 | `restrictions_expiry_replacement_and_shadow_select_exact_members` (compiler projection). TASK-016 owns signed lift activation. |
| H27 | A paused grant and the restriction pausing it leave the digest exactly at grant expiry | 010, 016 | `restrictions_expiry_replacement_and_shadow_select_exact_members` (compiler projection). TASK-016 owns expiry persistence. |

## Unreadable inputs

Test all 19 rows of [Appendix B.6](../../.adf-spec/spec/core.md#b6-when-an-input-cannot-be-read), including branches without a published example. TASK-013 covers the gate and TASK-049 verifies the service and lifecycle results.

| Input | Assertion | Tasks |
|---|---|---|
| Pause | After policy reads and step 1 succeed, advise A0, null computation, switch lowering and unreadable error | 011, 039 |
| Active catalog, defaults, locks or signer list | Refuse every request with `policy_unreadable` before validation or pause on both passes | 011, 016, 071 |
| Grant | Ignore the unreadable grant alone | 003, 010 |
| Failed replacement verification or lock check | Active version remains | 012, 016 |
| Unsupported field | Treat the containing document as unreadable by kind | 002, 063 |
| Target or required dependent | Unknown reach, criticality 3, no grants. Preconditions still apply. | 007, 010, 011 |
| Asset named by argument | Resolve at step 3 after pause. Refuse with `facts` if absent or unreadable. The asset is outside reach. | 007, 011 |
| Expired fact | Treat its value as unknown. A presence test is false without error. | 006, 017 |
| Count | Treat as reached and record the input error | 011, 039 |
| Recheck | No mechanical credit for that finding | 008, 018 |
| Cited finding | Exclude from request strength without an error | 008 |
| Missing or stale source | At any depth the affected finding cannot corroborate another | 008, 017 |
| Ledger | Refuse state changes when the decision cannot be recorded | 014, 042 |
| Missing or stale condition value | Apply lock or protection, omit grant, record those rule errors. Refuse a precondition. Report a property check as unverified and an action verification as `unverifiable`. | 006, 011, 019, 042 |
| Invalid facts or request | Reserve `unknown_action_type` for a well-formed request naming an absent type. All other step 1 failures give `invalid_request`. Invalid facts give `facts` at step 3. | 002, 011 |
| Fact name collides with an A.5 field or another fact | Refuse with `facts` at step 3 when the request uses that record | 002, 006, 011, 017 |
| Attributable evaluation error | Apply failed forbid or omit failed permit and record the error | 006, 011 |
| Unattributable evaluation error | Refuse even if the engine allowed | 011 |
| Policy unavailable for digest | Return `policy_unreadable`, set both digest fields to null and record why | 011, 014 |

## Worked cases and lock checks

TASK-009 and TASK-013 supplement the published cases using [the authority model](../../.adf-spec/docs/authority-model.md) and [the probe](../../experiments/cedar-probe/output.txt). Compute strength and band for each request. The probe supplies these inputs. Its corroborated noncritical revocation is moderate and loses A2 because the type has nothing to end.

Run `cargo test --locked --no-default-features --test gate authority_model -- --nocapture` for the twelve named decisions and the missing-criticality refusal. The protected domain-controller fixture applies a tag-based protection to a moderate action. The three lab rebuild fixtures supply a rechecked mechanical finding to match the grades used by the probe. The published versions of those vectors retain their original inputs.

The two generated policy suites in `tests/support/gate_properties.rs` use seed `1320261215` and 48 cases each. They compare grant permutations, test limits immediately below and at the boundary, and exercise each ceiling with a matching A3 grant. Proptest saves each failing seed and its minimized input under `target/*.proptest-regressions`. `weakened_ceiling_fails_the_same_property` checks that increasing an A1 lock to A2 triggers the original bound.

| Family | Additional checks |
|---|---|
| Low | Lock after failures, known-malicious quarantine, warning versus outside notice, class exceptions and mechanical workstation isolation |
| Moderate | Session revocation, process termination and account disablement on corroborated or single evidence. Isolate the A2 exclusion from grading. |
| High | Valuable deletion, database isolation, coordinated reset, wide rule rollout and outside notice. Use decision fixtures only. |
| Preparation | Take the best confirmed restore then degrade untested undo. Compare 15m/16m, 1/2 and 25/26. Keep declared restore separate for A2. |
| Planner | Compare equivalent effects for quarantine/delete, disable/remove, isolate/shutdown and rate-limit/block. Record the planner's lower-band choice. |

TASK-012 checks presence of every lock, protection and rate limit from signed documents and effective restrictions, strict schema validation and at least one effective witness per lock and protection. TASK-016 preserves the active policy on failure. TASK-013 tests grant monotonicity, permutation invariance and non-increasing ceilings. TASK-064 separately explores symbolic proof.

## Plexus and shadow evidence

After [range safety](027-range-safety.md), the gateway, collector and [offline comparison harness](029-translation-harness.md) can proceed independently. The first two share the pinned Plexus API and a run-scoped request ID. Their joint live test belongs to Map acceptance.

| Task | Required evidence | Negative control |
|---|---|---|
| [TASK-072](072-plexus-gateway.md) | Pinned Plexus deployment, one approved hosted route, capture in both directions, independent alert, stop, revocation and reset. Local runs have zero proxies. | Lose capture on restart, change the route or interrupt the observer. Verify refusal and invalidate the stale receipt. |
| [TASK-073](073-plexus-telemetry.md) | Observer-side joins across provider attempt, harness turn, MCP call, decision ID and signed record. Account separately for retries and turns without actions. | Remove a response, duplicate a join or mix runs. Reject incomplete proof and prevent sensitive text from reaching the planner or report. |
| [TASK-028](028-map-acceptance.md) | Both prerequisites complete. Run real local and hosted shadow inference over identical frozen observations. Keep host and network evidence distinct from inference traces. | Reject fixture-only evidence, missing identities, writes or shared counters. |
| [TASK-035](035-read-only-exit.md) | Map qualification and all five offline translations precede the five native comparisons. All must pass before Harden. | Verify the checklist without an owner prompt. Reject an altered digest, premature completion, a fixture presented as a native decision or a missing comparison. |
| [TASK-070](070-harden-acceptance.md) | A disposable external signer answers the exact A1 decision in a fresh isolated installation. | Verify the real repair and undo. Refuse a missing answer, changed bytes, replay and an unrelated key. |

## Specification and brief

| Source | Implementation and acceptance |
|---|---|
| §§1-4, 11-13 | 001, 021-024, 028, 035, 038, 070, 044, 046-049. Open interfaces, role separation, installation and cumulative profiles. |
| §§5-6, A.5-A.7 | 007-008, 017-020. Source assets, dated facts, three property states, per-asset work and request strength. |
| §7, A.1, B.1-B.2 | 004, 006-009, 023. Typed actions, target conditions, reach, preparation, profile and first matching band. |
| §8, A.2-A.4, A.8, A.10-A.11, B.3-B.6 | 002-004, 010-013, 071, 016, 036-047, 070. Policy reads before both passes, named grant signers, thresholds, approval and execution. |
| §§9-10, A.9 | 014-016, 021-024, 039-044, 070. Request fields and finding IDs in `decided.document`, signed events, expiry results, undo verification, external copies, shadow, scoped credentials and safe stop. |
| §§14-16, C | 005, 012-013, 071, 029-035, 048-049, 063-069. Measures, project fit, conformance and research. |
| Brief 1-2 | 002-016, 071, 036-042, 049. Examples and eleven core hash answers, 49 published decisions, 27 local groups, key rotation, digests, pause/lift, self-approval and lock failure. |
| Brief 3 | 029-034. After 027, test the harness and translators offline against synthetic expectations. 035, 063. After 028 and fresh admission, compare five pinned external processes on identical requests. Reject fixture evidence and explain every difference. |
| Brief 4-5 | 017-024, 072-073, 028. Every seeded asset, ten or more properties and two real model paths in shadow. |
| Brief 6-9 | 014-015, 021-022, 025-028, 072-073. Chain verification including independent tail comparison, installation, isolation, gateway evidence and role-bound MCP. |
| Brief 10-11 | 038-042, 070, 043-047. Approved repair, lease, approval threshold, broker validity, eviction, recovery and replay. |
| Brief 12 | 050-063. Item-specific and combined tests against the same core reference. |

## Threat-model checklist

| [Threat model](../../.adf-spec/docs/threat-model.md) item | Observable result | Tasks |
|---|---|---|
| 1 | The same behavior yields a finding independent of intent | 008, 018 |
| 2 | Multi-writer proxies, stores, repositories and datasets are mapped and watched | 017-018 |
| 3 | Shared write credentials violate a deterministic property | 020, 028 |
| 4 | Reappearance raises fresh work, with room for repeat containment or human approval | 039, 046 |
| 5 | Inventory and checks include own agents, privileges and network access | 017-020 |
| 6 | Agents coordinate only via protected knowledge-plane interfaces | 022-024 |
| 7 | Outside notice is high regret. Defaults yield A1 on strong evidence or A0 on single. Tests send nothing. | 046 |
| 8 | A contained shared-store scenario reports coordination and detection separately | 028, 067 |

## Conformance matrix

TASK-049 supplies the fixed core reference. Each item starts there. TASK-063 runs all 26 configurations. Compare `homefield inspect` output with the independently selected features in each build, including core, each single item, all twelve items and each omission. Each build must pass 49 published vectors, eleven core hash checks and 27 local test groups. These include both unreadable-defaults vectors, the five TASK-071 second passes and the `evidence-ended-left` hash. Compare core behavior with TASK-049. The 13 builds with L10 also require the tool-definition answer (12/12). The 13 without it require 11/11. Check complete decisions separately with controlled test ID sequences and clocks. Verify unique live IDs independently. Do not change the published comparator. For unsupported fields test B.6 with the containing document. Run positive and negative cases for every enabled item.

| Build | Configurations | Required checks |
|---|---|---|
| No additions | 1 | Independent one-owner core and rejection of unsupported extensions by kind |
| Each item alone | 12 | Core plus that item's cases without optional peers |
| All items enabled | 1 | Full interaction suite and five translated policy comparisons |
| All except each individual item | 12 | Eleven active suites, removed-item controls and unchanged core decisions |

| Item | Optional capability and boundary tests | Tasks |
|---|---|---|
| L1 | Signed promotion with `supports.grants` and `supports.unlocked_version`, rehearsal, threshold and restrictions on drift | 050 |
| L2 | Opt-in reversal lock, automatic removal from digest at expiry and early signed lift | 051 |
| L3 | IANA working hours, fresh on-call and freeze facts at both checks | 052 |
| L4 | Interface-set origin in A.4 and its hash, stable request hash | 053 |
| L5 | Integer 0-100 for every counted finding, including equality and no counted evidence | 054 |
| L6 | Deepest position, unscoped ties and unknown position. Visibility is for authors. | 055 |
| L7 | Explicit `parent` or null, named signing authority, named grant signers, every ancestor scope and inherited ceilings | 056 |
| L8 | No reservation by a proposal. First valid signed submission binds the ID. Activation requires quorum among named rules signers and passing lock checks. | 057 |
| L9 | `keeps_expiry`, confirmation extension, `closes` and human-confirmed suppression | 058 |
| L10 | Hash exactly `name`, `description` (null if absent) and `inputSchema` with no omissions. Recheck at load and on every use. | 059 |
| L11 | Owned placement with lease, skip and contact, removal without lease or reinstatement | 060-061 |
| L12 | Every cited class, including unrelated subjects. Empty or unreadable evidence fails. | 062 |

Record binary revision, pin, command, seed, model and harness settings where applicable, counts, failed checks and omitted evidence. Keep secrets and sensitive comparisons out of Git.
