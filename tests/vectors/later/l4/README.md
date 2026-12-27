# L4 candidate cases

The pinned ADF 0.1.1 specification publishes no L4 vectors. The local matrix
in this directory drives the authenticated MCP test in `tests/mcp/l4.rs`.
It crosses the 16 origin masks and an unfiltered grant with four configured
paths and an unclassified principal. That yields 85 local candidate decisions.
The test also checks evidence reopening, caller substitutions, a mismatched
peer UID and dispatch before and after the matching grant is paused.

The ledger approval test varies only origin at a controlled time and ID,
exercises a same-request-hash cross-origin replay and checks that the genuine
replay still succeeds. Report these local tests separately from the 49
published core vectors and eleven published core B.4 known answers.
