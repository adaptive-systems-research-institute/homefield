# Hold host isolation

The fixture signs the catalog in [catalog.yaml](catalog.yaml) with a disposable external owner key. The unlocked isolation entry follows the published workstation vector for ADF 0.1.1. The signed variant for Appendix A.1 adds the example's A2 type lock. The high-band grant uses the unlocked catalog. The release entry has its own condition and an A1 type lock. All cases use the shipped default matrix.

| Scenario | Gate result | Effect exercised in the guest |
| --- | --- | --- |
| Workstation, mechanical | Low A3 allow | Workload denied, management available, then approved release |
| Workstation, corroborated | Moderate A2 allow | Workload denied, management available, then approved release |
| Workstation, single | Moderate A1 approval required | Workload available before approval, then isolated and released |
| Workstation with A.1 type lock, mechanical | Low A2 allow | Policy only |
| Workstation with critical dependent, mechanical | High A1 approval required | Policy only |
| Critical host, corroborated, with either no grant or omitted grant band | High A1 approval required | Policy only |
| Critical host, corroborated, with a covering high-band grant | High A3 allow | Isolated, explicit release refused at A0 under a lock, then reconnected at expiry during pause |
| Same high grant with a site lock or protection | A2 with the lock, A1 with protection | Policy only |
| Isolation capability disabled | Refuse at preconditions | Policy only |

Every isolation has a one-hour lease. The range test uses two guest child processes on separate Unix sockets to observe workload access and management availability. The broker changes the workload access control. The probe grades isolation from denied workload access and a successful management response. It grades release from successful responses on both paths. The fixture changes an unrelated configuration value during the critical-host lease and checks that the value survives expiry. It verifies the evidence chain after each execution case.

```sh
cargo test --locked --no-default-features --test install hold_range::signed_host_policy -- --exact
cargo test --locked --no-default-features --test conformance
```

The qualified controller runs `install hold_range::range_host_isolation` on `host:workstation` and `host:critical` from a clean commit. It verifies the resulting receipt against the exact revision. The fixture measures workload access through local IPC in a disconnected guest. Range receipts are retained privately.

The integrated [Hold profile and qualification cases](qualification.md) cover overload, issuer loss and restart across both declared failure behaviors.
