# L8 cases

Published format coverage extracts the grant proposal example from the pinned
Later specification. `tests/l8.rs` checks the L8 document and the separate
Appendix A.2 intake path in both feature configurations.

`candidates.yaml` contains local proposals for `tests/mcp/l8.rs`. The socket
fixture supplies authenticated identities, evidence, the estate and its clock.
The owner CLI checks each signing order, grant ID binding and Appendix C.
The frozen gate requests compare complete decisions, including both digests.
The separately run core reference covers the 49 published gate vectors.
