# L11 inventory and contact candidates

ADF 0.1.1 publishes 49 core decisions and 11 core B.4 answers. The pinned suite
and the ADA-52 complete-decision reference run in both build configurations.
The L11 cases below are Homefield candidates. The pin contains zero published
L11 vectors.

| Candidate | Expected result |
| --- | --- |
| Owned synthetic inventory replay | One of two service visits is excluded when the marker has `decoy: true`. The real service is visited in both passes. |
| Placement inventory prerequisite | Fresh registration in installer-verified ownership scope is required. A stale, missing or unowned asset fails readiness. |
| Outside consumer | The inventory reports a gap for each consumer whose skip behavior remains unverified. |
| Structured contact | The assigned source's synthetic marker contact produces one finding with the asset, source, observation time and evidence digest. Missing registration, regular visits, raw payloads and mismatched sources produce no contact finding. |
| Core-only build | Asset documents with the unsupported field are unreadable under B.6. The valid core asset remains readable. |

Run `cargo test --locked --no-default-features --features l11` and
`cargo test --locked --no-default-features`. The fixtures use local replay
exports and have no live placement or removal.
