# Local MCP

`homefield mcp-serve <installation> <socket>` runs the `rmcp` server on a Unix socket. Launch `homefield mcp-connect <socket> <token-file> <service-uid>` as the stdio child for an MCP harness. The listener accepts a 64-character lowercase hexadecimal token followed by a newline. After a successful peer UID and token check, it returns one byte with value 1, then exchanges newline-delimited MCP JSON-RPC. The stdio child handles the authentication exchange and checks the server UID before sending the token.

Run the server as the installation's service account, and run agent harnesses under separate OS identities with access to their own token files. The installation root must belong to the service account and have mode 0700. The server checks its existing stores for writable group or other permissions, foreign ownership, symlinks and multiply linked files. Place the socket in a service-owned directory that agent accounts can traverse, such as a directory with mode 0711. The directory controls who may replace the socket. Peer credentials and tokens control who may use it. The server uses a persistent sibling `.lock` file to serialize bind and recovery. It removes the socket on SIGINT or SIGTERM and checks for a live listener before reclaiming a stale socket after a crash.

Use the installation directory created by [the owner CLI](first-run.md). The server verifies the installer key and opens the same policy, ledger and estate stores as the CLI. It keeps submitted findings in the private `findings/` inbox. The server holds the authority store's writer lock. Stop the server before running an owner command that needs the lock, then restart it to use the committed authority records, including any pause or signed lift.

In the private installation root, put a separately generated reference key and the principal registry in `mcp.json`. Each identity and each token digest appears once. Generate each token and the reference key independently with 32 random bytes, encoded as 64 lowercase hexadecimal characters. Store each token in its harness account's private token file. Compute the registry digest over the 64 ASCII characters before the optional terminating newline.

| Registry field | Value |
| --- | --- |
| `reference_key` | The 64-character hexadecimal key used for opaque references |
| `principals` | An array of objects with `role` (`reader` or `planner`), `identity` (`agent:…`), numeric Unix `uid`, and `token_digest` (`sha256:…`) |

## L4 request origin

Build with `--no-default-features --features l4` to enable origin restrictions.
In `mcp.json`, a planner registration may include `origin`. The server uses
the value from the registration selected by the peer UID and token check.
The same registration supplies the requester ID. Tool arguments that supply
either field are refused.

| Origin | Credential custody |
| --- | --- |
| `person_started` | A launcher controlled by an operator supplies a session credential when a person starts the run. |
| `unattended_agent` | The scheduled or continuously running harness holds its own credential. |
| `operator_playbook` | The operator's playbook runner holds its own credential. |
| `rule` | The deterministic rule runner holds its own credential. |

Use a separate principal and token for each initiating path. Keep credentials
for person-started runs and operator playbooks out of unattended harness
accounts. If the launcher cannot attest how a run started through credential
custody, omit origin from its registration. A bare CLI request file also
carries no verified origin. Both can use unfiltered grants. Approval still
requires a valid signature from an eligible person.

A grant with `origins` applies only to the listed origins. An empty list
matches none. The signed decision carries the verified origin. The request
hash continues to cover action type, target, arguments and findings. Approval
replay, an approval-deadline fallback and dispatch rechecks use the initiating
origin from the recorded decision.

L4 represents the distinction between a model draft and an operator playbook
in aegis, and between agent requests and deterministic containment rules in
kodeblue. [aegis comparison](../../tools/translators/aegis/README.md) ·
[kodeblue comparison](../../tools/translators/kodeblue/README.md)

Vigil's person-started write check uses the person's live role and an approval
for the exact call. An unattended proposal that qualifies for release faces
a separate execution check. Homefield rechecks the current gate policy against
the recorded origin at dispatch. The grant's origin mask only selects which
requests the grant covers. [Vigil comparison](../../tools/translators/vigil/README.md)

## Tool permissions

| Tool | Reader | Planner | Input and result |
| --- | :---: | :---: | --- |
| `submit_finding` | Yes |  | An A.7 finding, including the registered producer matching the authenticated reader and a SHA-256 evidence reference. Returns a finding reference. |
| `read_map` |  | Yes | An empty object. Returns current asset references, fixed types, criticality and resolved dependency references. |
| `read_findings` |  | Yes | An empty object. Returns schema-valid findings admitted under their current class, with references for identifiers and evidence. |
| `preview_action` |  | Yes | The same typed input as `request_action`. Commits a shadow decision using signed policy and current estate facts. Use its band and restore value to compare candidates. |
| `request_action` |  | Yes | The A.8 action type, target, arguments, findings and requested time. The socket supplies requester identity. Returns the projected decision after the ledger commits it. |
| `read_decision` |  | Yes | An object with the gate-issued `id`. Returns the decision for that ID if it belongs to the authenticated planner. |
| `propose_grant` (L8) |  | Yes | A grant proposal with an unsigned grant and earlier finding references. Returns the proposal ID. |

Use the target and finding references from the same connection's map and finding reads when making a request. Requests can also carry literal A.8 IDs. The gate reads policy before it validates the resulting request and resolves asset arguments after the pause check. Registered action names and argument names come from the signed catalog. For a property-subject finding, the property is reportable by reference and contributes no request strength.

The planner receives all A.4 fields. Asset IDs and finding IDs become opaque references. Rule conditions, requester and approver IDs, malformed caller values and free-text reasons also become opaque references. The gate-issued decision ID, request and policy digests, and hashes of counted approvals retain their ledger values. Owners can use the decision ID to locate the full evidence record. Tool descriptions and errors use fixed text.

Previews follow the same policy readability, pause and preparation rules as requests. The ledger marks them with `shadow: true` and a preview reason. They have their own evaluation and cannot enter approval intake. The selected request receives its own recorded decision, linked to the chosen preview by its request hash. The [planner skill](../../agents/planner/SKILL.md) defines the comparison and selection.

## Grant proposals

Build with `--no-default-features --features l8` to enable `propose_grant`.
Pass the L8 `grant_proposal` document with the authenticated planner's agent
ID as `proposed_by`. Cite at least one reference from `read_findings` on the
same connection. Each cited finding must exist and have an observation time
earlier than receipt. The tool stores the corresponding finding IDs for owner
review. Kodeblue's containment rules require two prior incidents. L8 requires
earlier findings and uses the core strength rules for action requests.

Inspect a proposal under the installation's service account. Add `--shadow`
to review a proposal produced in a shadow harness run.

```sh
homefield review-proposal "$state" "$proposal_id"
```

To prepare the embedded grant for the existing [external signing procedure](first-run.md#install-and-bootstrap),
supply the A.2 state and signature fields.

```sh
homefield review-proposal "$state" "$proposal_id" |
    jq '.proposal.grant | .state = "proposed" | .signatures = []' > draft-grant.json
```

The signed document goes through `homefield grant`. The first valid signature
from a named rules signer binds the grant ID to the signed content. Activation
requires distinct named rules signers to meet the defaults threshold and the
resulting policy to pass Appendix C. Proposal storage is separate from grant
bindings and active policy.

## Shadow harness runs

Start the service with `--shadow harness.yaml` for a local or hosted model
using the same MCP interface. The owner configuration supplies `agent`
(the authenticated planner identity), `model`, `harness` (name and version)
and `settings_digest` (SHA-256 of the recorded harness settings). Use the
same harness fields in the [shadow stage plan](first-run.md#stage-a-change).

In this mode, both `preview_action` and `request_action` take a `cost` object
with `tokens` and `seconds` from the harness. They evaluate the installation's
drafts alongside the policy and restrictions in force. The ledger records
each request as a shadow decision and includes the harness fields, cost and
run reference.
The service keeps one counter for the run. Restart it for a new model, version
or settings. Preview decisions have their own one-request evaluations.

Shadow readers submit to `shadow-findings/`. Admission, planner reads and
citations use the proposed catalog, including newly proposed finding classes.
Normal service mode uses the separate `findings/` inbox and active classes.
