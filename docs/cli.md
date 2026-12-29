# Command reference

`homefield --help` prints the exact arguments. `<dir>` is the installation directory. Most commands print JSON, and `-` in place of a file reads standard input where shown. The [first run](implementation/first-run.md) shows these commands in order.

## Install and inspect

| Command | What it does |
|---|---|
| `install <dir> <owner-public-key> <inventory-export>` | Creates the installation, its ledger key and draft policy. Running it again with the same key keeps existing state |
| `bootstrap <dir> <signed-first-list>` | Activates the first signer list and records a first shadow decision |
| `inspect <dir>` | Shows the profile, specification version, features, policy digests and ledger length |

## Map, check and decide

`check` and `decide` use the draft policy in shadow mode unless you add `--active`, which uses the signed policy in force.

| Command | What it does |
|---|---|
| `map <dir> [inventory-export]` | Prints the current map. With a file, imports it first |
| `check <dir> [--active]` | Evaluates each property against the map |
| `decide <dir> <request\|-> [--active]` | Evaluates one request and records the decision. It carries nothing out |

## Sign and change policy

| Command | What it does |
|---|---|
| `validate <file\|->` | Checks a document's format |
| `canonicalize <file\|->` | Prints the exact bytes to sign |
| `attach-signature <file\|-> <signer-id> <signature-file>` | Adds an OpenSSH signature to a document |
| `activate <dir> <signed-policy> [--stage <report>] [--witnesses <request-list>]` | Puts a signed document in force |
| `grant <dir> <signed-grant> [loss-statement-file] [--witnesses <request-list>]` | Submits a signed grant |
| `pause <dir> <restriction-id>` | Stops every action until a signed lift |
| `lift <dir> <signed-lift> [--witnesses <request-list>]` | Ends a pause or another restriction |

## Defend a Linux host

Linux only. These need root, because they read the SSH log and change the firewall and the kernel. See [host defender](implementation/host-defender.md).

| Command | What it does |
|---|---|
| `up <dir> --key <ssh-key> [--log <file>] [--keep <address>]... [--internal <network>]... [--decoy <file> \| --no-decoy] [--yes]` | Installs the defender, plants the decoy and signs the starting policy with your key |
| `defend <dir>` | Runs the defender in the foreground and prints one JSON line for each event |
| `shield <dir> <cve\|shield>` | Loads a reviewed kernel shield for 24 hours, if the gate allows it |
| `shield <dir> --list` | Lists the shields and how this kernel would attach them |
| `shield <dir> --probe <cve\|shield>` | Tests whether the kernel refuses the operation, and loads nothing |
| `undo <dir> <address\|cve\|shield>` | Ends a block or removes a shield early |

## Look up vulnerabilities

See [threat graph](implementation/threat-graph.md).

| Command | What it does |
|---|---|
| `threat-graph build <sources-directory> <graph.json>` | Builds the graph from downloaded public sources |
| `threat-graph exploited <graph.json> <product>` | Lists known exploited vulnerabilities in a product |
| `threat-graph explain <graph.json> <cve>` | Shows what one vulnerability is linked to |

## Approve

| Command | What it does |
|---|---|
| `review <dir> <decision-hash>` | Shows what an approval would allow |
| `answer <dir> <decision-hash> <signed-approval\|->` | Records a signed answer and, once enough have arrived, decides again |
| `resume-approval <dir> <decision-hash>` | Finishes an approval that was interrupted |
| `expire-approvals <dir>` | Closes unanswered requests and evaluates their fallbacks |
| `approval-notices <dir> <approver-id>` | Lists notices for one approver |

## Try a change before activating it

| Command | What it does |
|---|---|
| `shadow-stage <dir> <plan>` | Evaluates a proposed change on one asset |
| `shadow-compare <dir> <report>` | Compares the results with the outcomes you expected |
| `shadow-verify <dir> <artifact> <harness> <report>` | Checks that an artifact matches the staged one |

## Ledger and measures

| Command | What it does |
|---|---|
| `ledger-verify <directory> <ledger-public-key> <initial-signers> <installer> [--head <hash> \| --copy <directory>]` | Verifies the chain offline |
| `ledger-export <a9\|ocsf> <directory> <ledger-public-key>` | Writes the records as JSON Lines |
| `report <history.json\|->` | Computes the specification's [core measures](implementation/core-measures.md) |

## Agents

Unix only.

| Command | What it does |
|---|---|
| `mcp-serve <installation> <socket> [--shadow <harness>]` | Serves the reader and planner tools on a local socket |
| `mcp-connect <socket> <token-file> <service-uid>` | Connects an MCP harness to that socket over standard input and output |

## Commands from optional features

`promotion-check` and `promotion-history` need `l1`, `review-proposal` needs `l8`, the `disposition-*` commands need `l9` and `tool-review` needs `l10`. See [optional features](features.md).

## Range commands

`range-preflight`, `range-stop`, `range-environment`, `range-boundary-test`, `range-drill`, `range-plexus-drill`, `range-build`, `range-exercise` and `range-telemetry` operate the isolated test range. They are not needed to use Homefield. See [range controls](../tools/range/README.md).
