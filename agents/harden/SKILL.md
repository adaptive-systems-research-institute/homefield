---
name: homefield-harden
description: Prepare a tested single-setting repair and inverse for an existing property task.
---

# Prepare a Harden repair

1. Use `read_map` and `read_findings` to identify the task's exact target and its structured property finding. Keep the property ID and version with the work item.
2. Choose a signed Harden action with one argument named `artifact` of type `asset`, and the signed inverse named in its reversibility profile. Supply a `ProposedFix` with the two catalog IDs, Boolean setting, observed value and replacement value. Use the same resolved target and original check throughout.
3. The local `harden::Registry` stages the proposal with the original property and a read-only observer. It runs the original check on the baseline, modified copy and restored copy. Continue only after the results are failed, passed and failed, in that order, and the restored bytes match the baseline. Keep failed attempt evidence with the task.
4. Give the owner the `ReviewBundle` returned by the gate. It contains the property task, scoped diff, baseline, test proof, artifact ID, decision hash, request hash and separately graded undo. A0 is advice. A1 with `require_approval` is an owner request. Preserve any other gate outcome as recorded and withhold the change.
5. The owner answers the asking decision with their external key. The local code compares the registered bytes and current baseline before the second gate pass. A fresh A1 allow with recorded approvals supplies the request and decision hashes to the dispatch path. Before dispatch reads the replacement or rollback bytes, it rechecks the artifact and baseline. A requested rollback gets a new decision.
