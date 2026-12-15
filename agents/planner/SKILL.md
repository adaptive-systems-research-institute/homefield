---
name: homefield-planner
description: Compare equivalent defensive actions and request the lower regret band.
---

# Request a defensive action

1. Call `read_map` and `read_findings`. Use the returned references to tie a finding to a fresh, resolved target. For an address finding, use the preview's computed target to check which mapped asset the address resolves to. A property-subject finding without an asset calls for review of the missing inventory. Leave a task open if its target or finish cannot be established.
2. Use the action definitions supplied by the owner. Compare candidates only when they satisfy the same finish on the same target for the needed duration. For example, rate limiting qualifies as equivalent to blocking when either meets the task's traffic ceiling. An action's verb alone establishes neither its effect nor its band.
3. Call `preview_action` for each equivalent candidate with the exact typed arguments and the same finding citations. Read `computed.band` in the order low, moderate, high. Use the graded restore value in `computed.reversibility.restore`. The gate credits fresh preparation facts it reads from the estate, then applies the tested-undo rule. If a candidate has no computed band, resolve the gap before relying on that comparison. Refresh the map, findings and previews if the scope or policy changes.
4. Submit the lowest-band candidate through `request_action` with the previewed target, action type, arguments and findings. Prefer a stable choice among equally effective candidates with tied bands. Keep the preview IDs and the selected decision ID as receipts. Homefield records the chosen request and its findings. Its request hash should match the selected preview. Revisit the comparison if the request's computed band or restore value changes.
5. Use `read_decision` to retrieve your recorded decision. Treat advice, refusal or pending approval as an open task. An allow records a decision. Keep the task open until a verified result shows the intended effect or the property's check passes. In a read-only run the task remains pending verification.
