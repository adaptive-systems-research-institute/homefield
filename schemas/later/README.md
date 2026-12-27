# L1 earned autonomy

Build Homefield with `--features l1`. The
[promotion schema](promotion.schema.json) uses the core scalar and signature
definitions. `homefield inspect <dir>` lists the enabled item.

Start the action type at A1. Fix the thresholds before shadow replay. Count
each completed human judgment once and exclude unjudged decisions. After
rehearsing undo on a copy, the signer records the result and the model,
versioned harness and settings digest in a promotion. Use `homefield activate`
to submit the signed promotion. The existing signature quorum applies.

For a grant-only promotion, list each supported grant ID and use null for
`unlocked_version`. The action keeps its catalog lock. To remove it, prepare a
successor with the lock omitted and record that document's canonical hash in
`unlocked_version`. The signer submits the successor independently through
`homefield activate`, or submits the supported grant through `homefield grant`.
The current action type, grant and promotion each keep their own activation
record. Relock the catalog before binding a different unlocked version.

Use the private local administration path to supply observations as JSON or
YAML. Set `observed_at` to the UTC time the trusted observer captured the
evidence. An environment-only report uses `agreement: null`. The environment
fields identify the version actually observed.

```yaml
observed_at: 2026-12-14T14:31:07Z
agreement: {compared: 200, agreed: 190}
model: model-v1
harness: harness-v1
settings_digest: sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
wrong_action: false
failed_undo: false
```

Run `homefield promotion-check <dir> <promotion-id> <observation>` when
judgments arrive, a person identifies a wrong action, or the runtime
configuration changes. Homefield checks human counts and environment identity,
and the ledger supplies recorded undo failures. Only a fresh human sample
renews the deadline. Without one, the check demotes at the deadline. A running
local MCP service also checks the schedule. For standalone installations,
`homefield promotion-check <dir>` is the timer entry point. CLI administration
uses the same exclusive store lock as the service.

Each demotion records an A1 lock and a separate pause for every supported grant.
A fresh signed promotion provides the basis for recovery. Each restriction
remains until its own signed lift. Use `homefield promotion-history <dir>` to
inspect the complete signed activations, automatic restrictions and their lifts.
