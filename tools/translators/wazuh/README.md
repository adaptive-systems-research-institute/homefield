# Wazuh-Autopilot offline comparison

The translator uses an original synthetic policy informed by Wazuh-Autopilot
`07da85f90cf7696f0e4783d5302980e12b268e59` and ADF 0.1.1. The fixture
uses synthetic people, agents, and protected targets. It enables the hours
and manual two-person options to expose the policy boundaries. The source
policy ships with both options off. [Source defaults][settings]

## Rule coverage

| Shipped action | Risk | Mode | Hourly cap | Confidence | Candidate or limit |
| --- | --- | --- | ---: | ---: | --- |
| `block_ip` | Low | Inherit | 20 | 85% | Emitted as `block_address`, the shared request's action type, with one hourly counter. The fixture binds a single synthetic address and withholds fleet-wide scope. |
| `firewall_drop` | Low | Inherit | 20 | 85% | Permanent block on a synthetic address. Agent and firewall verification bindings require qualification. |
| `host_deny` | Low | Inherit | 20 | 85% | Persistent address denial. Host and account bindings require qualification. |
| `isolate_host` | High | Supervised | 3 | 90% | A1 lock, permanent isolation candidate. Bounded requests fail closed until automatic undo is qualified. |
| `kill_process` | Medium | Inherit | 10 | 90% | Omitted. A typed process identity and verified effect are unavailable. |
| `disable_user` | High | Supervised | 5 | 90% | Omitted. Host-local account identity and rollback require qualification. |
| `quarantine_file` | Medium | Inherit | 10 | 85% | Omitted. A typed file identity, custom script binding and rollback verification are unavailable. |
| `active_response` | Critical | Manual, disabled | 2 | 95% | Disabled fixture refuses. A separate inert candidate tests the A1 veto against an A3 grant. |
| `restart_wazuh` | Medium | Manual | 2 | 90% | Omitted. Manager and agent targets have different reach, and the catalog supplies no verifier. |

Source for each row: [action descriptions and default rules][catalog].
Confidence floors are L5 and business hours are L3. The translator issues
no standing grants. Positive controls inject an explicit synthetic grant
with known fixture facts so the gate can demonstrate the ceilings.
[Mode, confidence, hours, and count rules][policy]

The global observe mode refuses source proposals. Core pause yields A0
advice. Recommendation also maps to A0, leaving execution to people.
Explicit action rules override the global mode outside observe. The agent
ceiling lowers that result, and an unknown agent falls back to recommendation.
The source projects an agent's observe cap to manual. Core evaluates the
resulting cap for each synthetic identity in its own vector. Live cap
binding requires a trusted agent identity. [Mode and agent cap][policy]
[Proposal and deadline][proposals]

Supervised maps to A1 with one named person required within 60 minutes in
each band. Core's second pass binds approvals to the request and reads
current policy. The source two-person option separates the manual approver
and executor. The separate two-approval Core fixture shows the effect of
requiring two signatures. Homefield ships its existing one-owner defaults.
[Approval and execution][approvals]

Core counts all qualifying executions and valid pending allows of a type.
The source counts auto-approved records only. The supplemental cases cross
the configured threshold at 19 and 20 and include a distinct count where
Core is already at 20. Permanent blocks have no lease, remain in force until
undone, and carry no automatic rollback claim in the candidate. The offline
catalog has no execution adapter. [Count rules][policy] [Rollback][rollback]

The source protected-target policy examines target strings and selected
argument values. The vectors project only reviewed synthetic target facts.
Core refuses an absent or false clearance fact and adds an address boundary
for the shared synthetic corpus. Each sample outside that boundary therefore
stays in the report as a difference or mapping gap. [Protected targets][protection]

## Reproduce

```sh
cargo test --offline --locked --no-default-features --test translation
```

The tests replay the emitted policy through the Homefield gate against
in-memory snapshots. Supplemental cases use the same emitter with explicit
synthetic changes to the policy. The tests
validate the Appendix A documents and decisions, verify deterministic
translation, and reject fixture reports at the native evidence boundary.
No execution or estate write path participates.

[Shared report](shared-report.json) binds the original
[frozen requests](../requests.json). [Supplemental report](supplemental-report.json)
binds the exact [supplemental requests](requests.json).
[Candidate vectors](candidates.json) retain replay inputs and expected decisions
for the supplemental cases. [Translation](translation.json) retains the
generated documents and source-rule references. Unsupported entries identify
the missing target, action or lease representation. Expected source outcomes
are fixtures. ADA-37 owns the observations in the qualified range.

[catalog]: https://github.com/gensecaihq/Wazuh-Autopilot/blob/07da85f90cf7696f0e4783d5302980e12b268e59/backend/app/catalog.py#L7-L61
[settings]: https://github.com/gensecaihq/Wazuh-Autopilot/blob/07da85f90cf7696f0e4783d5302980e12b268e59/backend/app/settings_store.py#L78-L83
[policy]: https://github.com/gensecaihq/Wazuh-Autopilot/blob/07da85f90cf7696f0e4783d5302980e12b268e59/backend/app/policy.py#L83-L128
[proposals]: https://github.com/gensecaihq/Wazuh-Autopilot/blob/07da85f90cf7696f0e4783d5302980e12b268e59/backend/app/swarm/tools.py#L325-L350
[approvals]: https://github.com/gensecaihq/Wazuh-Autopilot/blob/07da85f90cf7696f0e4783d5302980e12b268e59/backend/app/api/ops.py#L238-L294
[rollback]: https://github.com/gensecaihq/Wazuh-Autopilot/blob/07da85f90cf7696f0e4783d5302980e12b268e59/backend/app/executor.py#L114-L143
[protection]: https://github.com/gensecaihq/Wazuh-Autopilot/blob/07da85f90cf7696f0e4783d5302980e12b268e59/backend/app/policy.py#L47-L76
