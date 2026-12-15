# First estate property pack

`proposals.yaml` contains ten properties and their finding class for a website, its management service, two build agents, an artifact store and one software dependency. Review the tags, thresholds, allowed privileges and destinations before adopting the proposals. Use the owner's signer ID in each property's `owner` field. One local owner can sign and submit the class, then each property, through the authority loader. The proposals carry empty signature lists.

The verifier reads a dated inventory and produces findings and work items. The finish test is the original signed check for the finding's subject. For a gate request, the sensing registry runs the active signed scope and check on the cited subject using the observation for that pass.

## Coverage

Every row uses `person:owner`, `check:property-verifier` and the `property.first-estate` finding class. The class admits `property` and each asset ID prefix in the example. If the estate uses additional prefixes, include them when signing the class so the verifier can report a gap on any asset whose scope is undecidable.

| Property ID | Severity | Interval | Subjects selected | Passing count | Controlled violation |
| --- | --- | --- | --- | ---: | --- |
| `no-public-management` | high | 1h | Management services | 1 | `service:management` is reachable from the internet |
| `nonhuman-owner-and-expiry` | high | 24h | Nonhuman identities | 3 | `identity:review` has no recorded expiry |
| `critical-service-patch-interval` | high | 24h | Services at criticality 2 or greater | 1 | `service:website` has an unmitigated known exploited vulnerability eight days old |
| `workstation-admin-distance` | high | 1h | Workstation login identities | 1 | `identity:workstation` reaches an administrator role in two delegation steps |
| `no-shared-agent-credentials` | high | 1h | Shared writable stores | 1 | `agent:build` and `agent:review` share a write credential on `store:artifacts` |
| `agent-assigned-identity` | high | 1h | Agents | 2 | `agent:review` runs as `identity:build` |
| `agent-privilege-bounds` | high | 1h | Agents | 2 | `agent:review` can manage the website |
| `agent-network-reach` | high | 1h | Agents | 2 | `agent:review` can reach the management service |
| `shared-store-monitoring` | medium | 1h | Shared writable stores | 1 | `store:artifacts` has no write monitor |
| `dependency-freshness` | medium | 24h | Services tagged as dependencies | 1 | `service:web-runtime` trails the current stable release by 31 days |

## Observation inputs

The Rust declarations in `properties::first_estate::fact_schema` define the named fact types. Each observed value carries its source, confirmation time and freshness limit. Omit unavailable values. Use an empty set for a complete observed set with zero entries.

- Tag management services `management`, nonhuman identities `nonhuman`, workstation identities `workstation-login`, administrator roles `administrator` and tracked software `dependency`. `management_internet_reachable` is a dated exposure observation.
- `expires_epoch_seconds` is the recorded UTC expiry in Unix seconds. Zero records a confirmed absence of an expiry. The check tests for a named person and a recorded expiry date.
- `oldest_unmitigated_exploited_days` is the age in whole days of the oldest known exploited vulnerability still unpatched and unmitigated on that service. Use zero when the complete observation finds none. `dependency_lag_days` is the gap in days between the deployed version's release date and the latest stable release date.
- `access_delegates` lists the identity IDs each identity can assume directly. The map follows at most two steps. An observed short path establishes a violation even if another branch is unreadable. A pass requires readable coverage through step two. The fixture includes a three-step path and a delegation cycle.
- `assigned_identity` is the owner-assigned ID. `identities` lists observed identities used by the agent. `privileges` and `egress_destinations` are the complete observed sets. Treat outside destinations as outside the allowed list.
- `write_monitoring` is a dated observation of whether the store's write activity is monitored. The store's `write_access` observation lists all automated writer grants. The map groups agent workloads by the inventory's local credential ID. Findings name the store and the affected workloads. Credential IDs and values stay out of the finding and its evidence.

## Fixtures

`passing.yaml` is a complete format-1 observation. `failing.yaml` specifies one change per row. Apply each change independently to the passing observation. A `fact` replaces the named observation's value on the given asset. A `credential` changes the named workload's local numeric grant ID on the subject store. The fixture contains a service writer whose grant uses the same local ID as one agent; the shared-agent check requires two distinct agent workloads.

Run `cargo test --locked --no-default-features --test properties first_estate` after fetching the pinned specification. The tests sign the drafts with a synthetic local owner, replay both ingestion orders, age the changed inputs, withhold inventory enumeration and verify repair with the original check.
