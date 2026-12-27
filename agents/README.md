# Reader and planner

Run the reader and planner as separate sessions in an existing MCP harness. Load each role's `prompt.md` and `SKILL.md` as trusted instructions. The sensing plane supplies event envelopes to the reader. The planner derives its tasks from Homefield's projected map and findings, with an owner-reviewed action vocabulary loaded as trusted configuration.

Use the [reader](config/reader.mcp.json) and [planner](config/planner.mcp.json) stdio examples in a harness that accepts `mcpServers`. Set the binary path, socket path, private token file and numeric service UID for each installation. Register each principal under its distinct OS identity as described in the [local MCP documentation](../docs/implementation/mcp.md).

Apply [the allowlists](config/allowlists.json) in the harness. Keep only the `homefield` server and disable built-in shell, files, network tools, inherited plugins and shared session memory. Run each harness in an OS sandbox with access limited to its instructions, the bridge, its own token file and socket. The bridge reads the token outside model context. A model provider credential, if used, belongs to the harness. Give the reader only its assigned observations and the planner only structured knowledge-plane data. Keep installation files, owner keys and estate credentials outside both sandboxes. On builds with the optional `l8` feature, add the `planner_l8` entries to the planner allowlist.

Run the deterministic property verifier in the sensing plane. The owner CLI can check signed properties with `homefield check INSTALLATION --active`. Route routine checks there before invoking a reader. Pass a reader's accepted findings to the planner only via `read_findings`. Both roles use the same knowledge plane with separate credentials and context.

The [synthetic replay](replays/README.md) exercises each role and captures the gate's decisions over the local socket.

For a known configuration defect, load the [Harden prompt](harden/prompt.md) and [skill](harden/SKILL.md) in the planner's read-only harness. The local staging code produces the owner review bundle. Its test uses the signed catalog, a disposable configuration copy and an external OpenSSH signer.
