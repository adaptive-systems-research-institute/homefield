# kodeblue offline comparison

This fixture translation uses kodeblue revision
[`0ec16f805d9420b5ae170a363d4bfd644f9c63ef`](https://github.com/Problem99-io/kodeblue/tree/0ec16f805d9420b5ae170a363d4bfd644f9c63ef)
and ADF 0.1.1 at the [Homefield pin](../../../adf-spec.toml).
The policy, observations and expectations are original Apache-2.0 fixture
data. The integration test calls the Homefield gate with in-memory snapshots
and disposable authorities. It never calls a dispatcher, external executable
or model.

## Source inventory

| Source rule or field | Pinned source | Core candidate or limit |
| --- | --- | --- |
| Host `response.mode` and `hub_max_mode` | [Response policy](https://github.com/Problem99-io/kodeblue/blob/0ec16f8/internal/blue/respond/respond.go#L24-L95), [Response actions](https://github.com/Problem99-io/kodeblue/blob/0ec16f8/docs/kodeblue.md#response-actions) | Off pauses to A0. Recommend maps to A1 for the scoped operator-approval fixture. Contain corresponds to A3 for an authorized permanent action. With the fixture's absent owner grant the candidate advises. Real hub delegation remains a limit. |
| Fleet tightening | [Hub policy](https://github.com/Problem99-io/kodeblue/blob/0ec16f8/docs/hub.md#what-operators-can-and-cannot-do-from-the-hub) | Flatten the stricter mode and lower cap in the supplied snapshot. Live layering, added protection lists, allowlist intersections and hub authorization are outside this fixture mapping (L7). |
| `block_ip`, including CIDR | [Response policy](https://github.com/Problem99-io/kodeblue/blob/0ec16f8/internal/blue/respond/respond.go#L140-L201), [Rule scope](https://github.com/Problem99-io/kodeblue/blob/0ec16f8/internal/blue/respond/rules.go#L197-L223) | `block_address` has a Cedar CIDR precondition, `lease: none` and an independent estate-wide action-type cap. The rule CIDR also restricts the manual synthetic candidate. |
| Static IP protections and live dependency checks | [Response checks](https://github.com/Problem99-io/kodeblue/blob/0ec16f8/internal/blue/respond/respond.go#L173-L201), [Live infrastructure checks](https://github.com/Problem99-io/kodeblue/blob/0ec16f8/internal/blue/respond/infra.go#L16-L50), [Endpoint checks](https://github.com/Problem99-io/kodeblue/blob/0ec16f8/internal/blue/respond/guards.go#L232) | The synthetic precondition requires a fresh clearance for the address on the selected host. False or absent clearance refuses. An estate implementation would need authoritative observations for protected ranges, local addresses, gateways, resolvers, live SSH, private outbound peers, and hub and model endpoints. |
| `max_actions_per_hour` and `max_per_hour` | [Host journal count](https://github.com/Problem99-io/kodeblue/blob/0ec16f8/internal/blue/respond/respond.go#L331-L347), [Rule count](https://github.com/Problem99-io/kodeblue/blob/0ec16f8/internal/blue/respond/rules.go#L360-L405) | Host count covers all response actions on one host. Rule count covers a single rule on that host. They are separate fixture inputs. The separately declared Core type cap, applies to the estate-wide type count including unused allow decisions still in force. Core requires approval at its cap. Synthetic eligibility records the source's harder veto. |
| Rule proposals, approval and lifecycle | [Containment rules](https://github.com/Problem99-io/kodeblue/blob/0ec16f8/docs/kodeblue.md#containment-rules), [Rule authority](https://github.com/Problem99-io/kodeblue/blob/0ec16f8/internal/blue/respond/rules.go#L299-L405) | The proposed grant draft records UTC expiry calculated from approval time and approved days. It carries no signature and never enters replay policy. Hold proposal evidence and hash-bound approval for L8, and authenticated requester origin for L4. A fixture eligibility observation checks the named detection and the expiry, while the unattended grant stays withheld for L12 and target-extraction binding. Rule pause and delete confer no Core authority. |
| `quarantine_file` and its `path_prefix` rule variant | [Response actions](https://github.com/Problem99-io/kodeblue/blob/0ec16f8/docs/kodeblue.md#response-actions), [Rule scope](https://github.com/Problem99-io/kodeblue/blob/0ec16f8/internal/blue/respond/rules.go#L197-L223) | Unmapped. Path resolution, subtree boundaries, protected administrator keys and safe restore depend on facts this candidate cannot verify. |
| `kill_process`, `disable_ssh_key`, `lock_user`, `stop_unit` | [Response actions](https://github.com/Problem99-io/kodeblue/blob/0ec16f8/docs/kodeblue.md#response-actions), [Response guards](https://github.com/Problem99-io/kodeblue/blob/0ec16f8/internal/blue/respond/guards.go) | Unmapped. The fixture provides no PID identity and preserved-binary checks, key or account resolution and administrator guards, or protected unit matching. |
| Finding disposition and expiring benign allow rules | [Triage and protection](https://github.com/Problem99-io/kodeblue/blob/0ec16f8/docs/kodeblue.md#keeping-false-positives-down-without-going-blind), [Containment rules](https://github.com/Problem99-io/kodeblue/blob/0ec16f8/docs/kodeblue.md#containment-rules) | L9. An authorization to block conveys no authority to close the finding or absorb future findings. |

The parser accepts the reviewed fixture's explicit subset of host TOML,
a fleet overlay and one approved address-only rule. Other fields fail parsing.
The checked-in documents use disposable fixture signatures. Their defaults
represent independent policy snapshots for comparison. The draft describes
the standing rule for handoff and is excluded from every effective policy.
Grant expiry stops future use. A permanent block itself has no lease.

## Reproduce and hand off

```sh
cargo test --offline --locked --no-default-features --test translation
```

The [shared report](shared-report.json) covers all 26 requests with 1 match,
1 difference and 24 unsupported cases. The [supplemental report](supplemental-report.json)
covers 11 cases with 8 matches and 3 differences. Each report uses the
[comparison schema](../comparison.schema.json), pins the source revision,
binds the exact input bytes and retains both sides' case digests. The
translated digest binds the Core decision policy digests by request ID,
the mapping gaps and the withheld draft.

The shared comparison uses the [frozen request bytes](../requests.json) as
written. The [supplemental corpus](requests.json) repeats the exact address
request with separate case IDs and the supplied host, history, detection and
dependency observations. Use these two corpus files and the reported request
IDs and digests for TASK-035. The two hosts have the same estate-wide type
count in the control and different host-local counts. The rule cap is tested
separately. For an unreadable dependency the fixture expects fail-closed
behavior. Native behavior in that case remains for the qualified range to
observe. The approval duration and normalized identities are fixture terms.

To regenerate the reports and Appendix A [candidates](candidates.json), run
the test with `UPDATE_KODEBLUE_FIXTURES=1` and then run it normally to verify
deterministic output. The [dependency vectors](dependency-vectors.json) retain
the full Core inputs for the same request before and after it becomes
protected. The harness rejects fixture evidence at native intake.

## Detection-specific translation

With the `l12` feature, `translate_l12` maps the pinned fixture's repeated
failed-login detection to `auth.bruteforce` and emits an unsigned grant
draft. Register the class and its authenticated producers in the signed
catalog before submitting the grant. Each citation must match a listed class.
The source rule's validity period sets the expiry. The action type holds the
block lease and the cap. For this single-rule fixture, the translated cap is
the smaller of the source rule cap and the configured action-type cap.
Homefield counts across the estate by action type. kodeblue counts per server
and per rule. The native rule checks and Homefield decisions are compared
separately from live trigger dispatch and runtime counts.
