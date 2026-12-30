# Optional features

ADF 0.2.0 defines a core and twelve additions. Homefield builds each addition as a Cargo feature. All are off by default, and turning one on does not change any published core decision.

```sh
cargo install --path . --locked --features l4,l12
homefield inspect <dir>    # lists the features in this build
```

If a policy document uses a field from a feature the build lacks, the document is unreadable and the gate refuses requests until that is fixed.

| Feature | What it adds | Commands or tools | Details |
|---|---|---|---|
| `l1` | Promotes an action type to more autonomy on recorded evidence, and takes it back when a check fails | `promotion-check`, `promotion-history` | [schema and use](../schemas/later/README.md) |
| `l2` | After a person rejects or undoes an action, holds that action type on that target for a set time | | [cases](../tests/vectors/later/l2/README.md) |
| `l3` | Limits a grant to working hours, on-call cover or outside a change freeze | | [cases](../tests/vectors/later/l3/README.md) |
| `l4` | Limits a grant by how the request started: a person, an unattended agent, a playbook or a rule | | [MCP setup](implementation/mcp.md#l4-request-origin) |
| `l5` | Sets a minimum confidence for the findings behind a request | | [cases](../tests/vectors/later/l5/README.md) |
| `l6` | Limits a grant or a lock by the intruder's position | | [examples](../examples/catalogs/l6/), [cases](../tests/vectors/later/l6/README.md) |
| `l7` | Lets the organization delegate signing to teams within a scope | | [cases](../tests/vectors/later/l7/README.md) |
| `l8` | Lets a planner propose a grant for a person to review. A proposal has no effect on its own | `propose_grant` (MCP), `review-proposal` | [MCP setup](implementation/mcp.md#grant-proposals) |
| `l9` | Makes closing, suppressing or allow-listing a finding a gated action | `disposition-execute`, `disposition-draft`, `disposition-confirm`, `disposition-expire` | [cases](../tests/vectors/later/l9/README.md) |
| `l10` | Pins the definition of a tool an adapter calls, and withdraws the tool if it changes | `tool-review` | [tool pins](implementation/architecture.md#tool-pins) |
| `l11` | Registers, places and removes decoys. Not reachable from the installed program | | [decoys](implementation/l11-decoys.md) |
| `l12` | Limits a grant to listed classes of finding | | [cases](../tests/vectors/later/l12/README.md) |
