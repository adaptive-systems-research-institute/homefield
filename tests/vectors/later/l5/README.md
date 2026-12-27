# L5 confidence floor

Build with `--no-default-features --features l5` to enable the optional
`confidence` field on findings and `minimum_confidence` on grants.
Each field is a whole percentage from 0 to 100. The grant applies only if
every finding counted by §6 reports at least the floor. A request needs at
least one counted finding. Strength is still computed from the registered
producers, the source graph and any deterministic recheck.

The [schema extensions](../../../../schemas/later/l5/) add their `properties`
to the corresponding finding and grant definitions in the core schema. The
operational schema and the MCP reader tool load the finding field when L5
is enabled. In a core-only build, B.6 applies to the containing document.
An installation with an activated L5 grant needs L5 to reopen its evidence
ledger, which includes the signed grant in its activation record.

## Local candidate cases

[confidence.json](confidence.json) overlays the pinned workstation-isolation
fixtures. Each row declares the counted reports, the grant floor and strength
requirement, and the expected level. A JSON null in the reports array omits
that finding's confidence. The replay signs the finding classes and grants
with disposable keys and uses the Appendix C comparator.

The source probes apply six thresholds to the shared corpus's
`isolate-confidence-low` case. The pinned ADF comparison reports AiSOC's
floors as 0.90, 0.98 and 0.99, which become 90, 98 and 99. The pinned
Wazuh-Autopilot fixture in `tools/translators/wazuh/policy.json` already
stores 85, 90 and 95 as percentages. Its floors are exercised as grant
predicates on the same synthetic request. The probes test the source numbers
under Homefield's evidence and authority rules.

## Run the checks

```sh
cargo test --locked --no-default-features --features l5
cargo test --locked --no-default-features
```

The ADF 0.1.1 pin publishes 49 core decisions and eleven core B.4 answers.
The core reference compares full decisions with controlled clocks and IDs in
both builds. Ledger tests exercise ID uniqueness on live decisions. The L5
suite reports 10 proposed local decisions and 90 source-threshold projections
separately from the published results. The schema, MCP and approval-pass
controls exercise the operational boundaries.
