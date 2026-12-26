# First run with one owner

Homefield runs the Map profile. It reads an inventory export, checks security
properties and records gate decisions. The installer provisions no estate
accounts or tokens. It reads the export through a read-only file descriptor
and keeps its own copy. The local ledger key signs evidence. Keep the owner
key in your external signer.

## Install and bootstrap

Build or install the executable as described in the [README](../../README.md).
Use an OpenSSH public key for your owner identity and a format-1 inventory
export. Keep the installation directory separate from the estate.

For a disposable walkthrough from the repository root, make an external test
key and refresh the timestamps in the synthetic inventory.

```sh
demo=$(mktemp -d)
ssh-keygen -q -t ed25519 -N '' -f "$demo/owner"
observed=$(date -u '+%Y-%m-%dT%H:%M:%SZ')
sed -e "s/2026-12-12T14:31:07Z/$observed/g" \
    -e 's/"name":"management_internet_reachable","value":false/"name":"management_internet_reachable","value":true/' \
    examples/properties/passing.yaml > "$demo/inventory.yaml"
chmod 444 "$demo/inventory.yaml"

state="$demo/homefield"
homefield install "$state" "$demo/owner.pub" "$demo/inventory.yaml"
homefield inspect "$state"
```

The install writes the first signer list for `person:owner` and puts it
alongside the drafts in `"$state/drafts"`. Sign the canonical bytes using the
external owner key, then give Homefield the signed document.

Make any initial policy edits before bootstrap so the first run evaluates
the same drafts that you plan to sign.

```sh
sign_adf() {
    homefield canonicalize "$1" > "$demo/canonical"
    ssh-keygen -Y sign -f "$demo/owner" -n adf < "$demo/canonical" > "$demo/signature"
    homefield attach-signature "$1" person:owner "$demo/signature"
}

sign_adf "$state/drafts/signers.json" > "$demo/first-signers.json"
homefield bootstrap "$state" "$demo/first-signers.json"
```

Bootstrap activates the first signer list and records a shadow inspection
using the proposed defaults and catalog. The `activated` receipt identifies
the signer-list record. The following `decided` record is the first shadow
observation. If writing the observation fails, resubmit the same signed list.

Archive the signed first list and a copy of `"$state/ledger.pub"` as verification
inputs. Repeating the install command with the same public key opens existing
state and preserves signed documents, the ledger and restrictions. To ingest
a newer export, run `homefield map "$state" new-inventory.yaml`.

## Preview the estate and a decision

```sh
homefield map "$state"
homefield check "$state"

cat > "$demo/request.yaml" <<EOF_REQUEST
kind: action_request
spec: adf/0.1
action_type: inspect_service
target: service:website
arguments: {}
findings: []
requested_by: person:owner
requested: $(date -u '+%Y-%m-%dT%H:%M:%SZ')
EOF_REQUEST

homefield decide "$state" "$demo/request.yaml"
```

The sample inventory produces a violation for `no-public-management`.
`check` reports the property version, selected assets and findings for the
shadow catalog. `decide` returns a signed A.9 evidence record. Its decision
has `shadow: true` and digests for the policies it evaluated. Map has an empty
actuator inventory, so even a decision with `outcome: allow` has no execution
route. The `--active` flag evaluates signed policy. Before the defaults take
effect, an active decision records `policy_unreadable`.

## Put policy in force

Activate a finding class before its properties.
The first defaults take one valid signature. Their chosen threshold applies to
later changes, including signer rotations and lifts.

```sh
for draft in defaults action_type-inspect_service \
    finding_class-property.first-estate property-no-public-management
do
    sign_adf "$state/drafts/$draft.json" > "$demo/signed.json"
    homefield activate "$state" "$demo/signed.json"
done

homefield check "$state" --active
homefield decide "$state" "$demo/request.yaml" --active
```

The CLI accepts a signed grant through `homefield grant "$state" signed-grant.json`
after the defaults and the grant's action types are in force. A grant at the
high band also takes a file with the signer's loss statement as its last
argument. The CLI keeps evidence local and requires `record_copy: null` in
its defaults.

For policy with locks, protected targets or rate limits, pass
`--witnesses request-list.json` to `activate`, `grant` or `lift`. Supply a JSON
or YAML list of A.8 requests whose targets and facts match those controls in
the latest imported inventory. Homefield uses the requests to check the
candidate policy. It never submits them for execution.

## Review an approval request

When an active decision returns `require_approval`, use the top-level
`decision` hash from its evidence record. Review shows the action and its
arguments, the cited findings available locally, the declared undo action,
and the asking band's approvers, quorum and deadline.

```sh
homefield review "$state" "$asking" > "$demo/review.json"
```

After reviewing those details, use the review's hashes in an A.8 answer.
Set `answer` to `approve` or `reject` and `decided` to the time of the
answer in UTC. The one-owner installation uses `person:owner`.

```sh
jq --arg time "$(date -u +%Y-%m-%dT%H:%M:%SZ)" '{
    kind: "approval", spec: "adf/0.1",
    decision: .decision_hash, request_hash: .decision.request_hash,
    approver: "person:owner", answer: "approve", decided: $time
}' "$demo/review.json" > "$demo/answer.json"
sign_adf "$demo/answer.json" > "$demo/signed-answer.json"
homefield answer "$state" "$asking" "$demo/signed-answer.json"
```

The result includes the stored answer. When the asking quorum arrives,
`replay` holds the new decision under current policy and facts. An A1
allow lists the approvals it counted and its execution window. A rejection
closes the request. If the process stops after recording the quorum,
`homefield resume-approval "$state" "$asking"` records the replay from
the existing answers. Both commands return ledger evidence and perform
no estate actions.

Run a deadline sweep and read the local notices for the named approver.
The sweep closes live requests that reached their deadline below quorum.
It evaluates each configured fallback against current policy and facts and
records a fresh decision. Repeating the sweep after a restart recovers pending
fallbacks. Each notice uses the original asking decision hash as its stable ID.

```sh
homefield expire-approvals "$state"
homefield approval-notices "$state" person:owner
```

## Stage a change

Choose one mapped asset and prepare a JSON or YAML plan. Supply the exact
proposed policy under `candidate.policy`. For content such as a detection
file, supply its byte digest under `candidate.artifact` and replay requests
from the small-scope trial of that content. The owner supplies the expected
gate outcome for each request. The harness supplies measured token and
elapsed-second totals. If a request cites a finding, retain that finding in
the installation's MCP findings store. Set `shadow_findings: true` to replay
findings from the separate shadow inbox. To stage a finding class, cite a
finding of that class on the selected asset. To stage a property, set
`owner_property` to `passed` or `violated` for the selected asset. The
comparison includes the property check and its findings. An excluded or
unverified asset fails the comparison.

```yaml
target: service:website
harness:
  agent: agent:planner
  model: local-model
  harness: planner-harness 1.2
  settings_digest: sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
candidate:
  artifact: sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
trials:
  - owner_outcome: allow
    cost: {tokens: 124, seconds: 2}
    request:
      kind: action_request
      spec: adf/0.1
      action_type: inspect_service
      target: service:website
      arguments: {}
      findings: []
      requested_by: agent:planner
      requested: 2026-12-15T12:00:00Z
```

```sh
homefield shadow-stage "$state" plan.yaml > "$demo/stage.json"
homefield shadow-compare "$state" "$demo/stage.json"
```

The comparison joins the owner's outcomes to signed decisions by request
hash and decision hash. A stage passes when every outcome agrees and every
decision resolves to the selected asset with a reach of one. Each invocation
starts its own hourly count. An allow enters that count at decision time
and drops out exactly one hour later.

For catalog, defaults or property content beyond the installation drafts
evaluated at bootstrap, supply the report with
`homefield activate "$state" signed-policy.json --stage "$demo/stage.json"`.
If the replacement needs witnesses, put `--witnesses request-list.json` after
`--stage`. Activation still checks the owner's signature and current policy.
A wider content rollout can check the exact artifact and harness using
`homefield shadow-verify "$state" detection.yaml harness.yaml "$demo/stage.json"`.
Homefield returns the comparison on success. The publishing system remains
responsible for applying the content and its own authorization.

## Stop and verify

```sh
homefield pause "$state" stop-demo
homefield decide "$state" "$demo/request.yaml"
homefield ledger-verify "$state/evidence" "$state/ledger.pub" \
    "$demo/first-signers.json" person:owner
```

The pause returns a restriction hash. To lift it, put that hash in the
`lifts` field of an A.11 lift, sign the lift externally and run
`homefield lift "$state" signed-lift.json`. Submit a new request after the lift
for a fresh decision. For independent completeness verification, archive a
verified ledger head and pass it back with `--head`, or supply an independent
copy with `--copy`. [Ledger verification](ledger-verification.md)
