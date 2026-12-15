# Local MCP

`homefield mcp-serve <installation> <socket>` runs the `rmcp` server on a Unix socket. Launch `homefield mcp-connect <socket> <token-file> <service-uid>` as the stdio child for an MCP harness. The listener accepts a 64-character lowercase hexadecimal token followed by a newline. After a successful peer UID and token check, it returns one byte with value 1, then exchanges newline-delimited MCP JSON-RPC. The stdio child handles the authentication exchange and checks the server UID before sending the token.

Run the server as the installation's service account, and run agent harnesses under separate OS identities with access to their own token files. The installation root must belong to the service account and have mode 0700. The server checks its existing stores for writable group or other permissions, foreign ownership, symlinks and multiply linked files. Place the socket in a service-owned directory that agent accounts can traverse, such as a directory with mode 0711. The directory controls who may replace the socket. Peer credentials and tokens control who may use it.

The installation layout uses the authority store's `documents/`, `evidence/` and `proposals/`, the read-only `estate/` observation store and the service's `findings/` inbox. `ledger-key` and `ledger-key.pub` hold the dedicated SSH ledger key pair. The `pause` file accepts `true` or `false`. A missing or unreadable value takes the gate's unreadable-switch path.

In the private installation root, put the installer ID, a separately generated reference key and the principal registry in `mcp.json`. Each identity and each token digest appears once. Generate each token and the reference key independently with 32 random bytes, encoded as 64 lowercase hexadecimal characters. Store each token in its harness account's private token file. Compute the registry digest over the 64 ASCII characters before the optional terminating newline.

| Registry field | Value |
| --- | --- |
| `installer` | The `person:…` ID that signed the installation's first signer list |
| `reference_key` | The 64-character hexadecimal key used for opaque references |
| `principals` | An array of objects with `role` (`reader` or `planner`), `identity` (`agent:…`), numeric Unix `uid`, and `token_digest` (`sha256:…`) |

## Tool permissions

| Tool | Reader | Planner | Input and result |
| --- | :---: | :---: | --- |
| `submit_finding` | Yes |  | An A.7 finding, including the registered producer matching the authenticated reader and a SHA-256 evidence reference. Returns a finding reference. |
| `read_map` |  | Yes | An empty object. Returns current asset references, fixed types, criticality and resolved dependency references. |
| `read_findings` |  | Yes | An empty object. Returns schema-valid findings admitted under their current class, with references for identifiers and evidence. |
| `request_action` |  | Yes | The A.8 action type, target, arguments, findings and requested time. The socket supplies requester identity. Returns the projected decision after the ledger commits it. |
| `read_decision` |  | Yes | An object with the gate-issued `id`. Returns the decision for that ID if it belongs to the authenticated planner. |

Use the target and finding references from the same connection's map and finding reads when making a request. Requests can also carry literal A.8 IDs. The gate reads policy before it validates the resulting request and resolves asset arguments after the pause check. Registered action names and argument names come from the signed catalog. For a property-subject finding, the property is reportable by reference and contributes no request strength.

The planner receives all A.4 fields. Asset IDs and finding IDs become opaque references. Rule conditions, requester and approver IDs, malformed caller values and free-text reasons also become opaque references. The gate-issued decision ID, request and policy digests, and hashes of counted approvals retain their ledger values. Owners can use the decision ID to locate the full evidence record. Tool descriptions and errors use fixed text.
