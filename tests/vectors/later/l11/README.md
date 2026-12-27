# L11 inventory, contact and lifecycle candidates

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
| Local placement lifecycle | A signed placement is published only after registration and skip checks. Unknown, disputed and third-party targets, a failed map import and a failed effect commit leave the marker absent. |
| Lease and independent removal | An expired placement is removed while unrelated edits survive. Confirmation keeps the marker active until its separate removal. The removed marker stays absent after the former lease date. An operator replacement survives expiry. |
| Catalog schema | Placement requires a lease and names removal as its inverse. Removal has no lease or inverse. A core-only build treats either declaration as unsupported. |
| Reopen with L11 disabled | A core-only build recovers the signed activation history. An active Deceive declaration makes the catalog unreadable under B.6 on both gate passes. |

Run `cargo test --locked --no-default-features --features l11` and
`cargo test --locked --no-default-features`. The published comparator,
the eleven known answers and the 49 controlled decisions are separate from
these candidates. The lifecycle test also checks live decision uniqueness.

The admitted test is `install l11_range::range_decoy_lifecycle` with the
synthetic service labels in [actions.yaml](actions.yaml). The controller
enables L11 and verifies the disposable range. The local workflow child uses
process I/O and a disposable file. Retain the verified receipt privately.
