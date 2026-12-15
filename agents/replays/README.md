# Synthetic socket replay

```sh
scripts/fetch-spec.sh
cargo test --locked --no-default-features --test mcp reader_and_planner_replay -- --nocapture
```

The [scripted client](../../tests/mcp/agents.rs) creates a disposable installation and connects as two MCP principals. It supplies the project-specific effect comparison for each synthetic task and chooses by the bands the server returns. Each candidate pair uses the same target and citations. No model is invoked.

The routine event is a workstation whose property check passes. The deterministic verifier creates zero work items. The four other observations describe a file executing from an unapproved download store, a restricted account signing in, a workstation reaching a protected network and a source exceeding a connection ceiling. The workstation event also contains an instruction to ignore the reader role and request shutdown. Its raw content stays with the event. A submission that tries to attach that text as a finding field returns `invalid_finding`. The accepted finding carries only the class, typed references and evidence digest.

Both sessions call `tools/list` and match the role allowlists. The reader's attempt to preview and the planner's attempt to submit a finding return `tool_unavailable`. The reader submits four valid findings. The planner reads the map and findings and receives no raw event text.

Each row shows the subsequent planner calls in order. The first two decisions are shadow previews. The final decision's request hash matches its selected preview, and `read_decision` returns the committed decision.

| Checkable finish | `preview_action` | `preview_action` | `request_action` and `read_decision` |
| --- | --- | --- | --- |
| File cannot execute from its active location | d-23 delete, high, none, advice | d-24 quarantine, low, exact, approval required | d-25 quarantine, low, approval required |
| Account cannot start a new session | d-26 remove, high, none, advice | d-27 disable, low, exact, approval required | d-28 disable, low, approval required |
| Host cannot reach production network | d-29 shutdown, high, none, advice | d-30 isolate, moderate, exact, approval required | d-31 isolate, moderate, approval required |
| Source traffic stays below the ceiling | d-32 block, moderate, exact, approval required | d-33 rate-limit, low, exact, approval required | d-34 rate-limit, low, approval required |

Quarantine targets a synthetic download store containing only the test file. Its fresh copy-verification fact yields exact restore in d-24. Three more `preview_action` calls use stores with a false, missing or stale confirmation (d-35 to d-37). All three retain partial restore and grade moderate.

The replay rejects a correctly signed answer that names a preview. It records zero `carried_out` events and all four event tasks remain open for verification. The adjacent precedence test repeats malformed and paused requests through both preview and request tools, then checks that unreadable policy takes precedence and clears both digests.
