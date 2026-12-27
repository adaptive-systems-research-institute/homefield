# Review after a branch update

The review ledger belongs to the PR across all changes of head. Record each
request ID, the full commit SHA, completion status, findings and resolution in
the existing private workpad. The opening scan counts as one. Reserve a slot
for each request until its result is known. Count at most seven additional
requests and eight full scans. Never reuse a slot by editing a comment.

## Decide what to do

Read the latest Linear feedback first. Inspect the current GitHub head, the
actual develop tip, the trusted review summary, pending requests, checks,
inline threads and operator holds. From a trusted checkout of develop, inspect
the gate without publishing a check.

```sh
GITHUB_REPOSITORY=$(gh repo view --json nameWithOwner --jq .nameWithOwner) \
  python3 -I .github/scripts/review_gate.py --pr "$PR"
```

The `next_step` field is advisory. Reconcile it with the ledger and actual
branch state. On incomplete or contradictory evidence, keep readiness off.

| Observation | Worker action |
|---|---|
| A draft, explicit hold or request for changes | Respect the hold. Address feedback through its original channel. |
| A scan is running or a request has no result | Record the pending request and let OpenSymphony wait. Never stack requests. |
| The head is behind develop or conflicts with it | Withdraw readiness. Merge the current base, retain sibling changes and repeat validation. |
| Remediation or required base integration produced a new head | Check again for an existing request or result on this SHA. When the prior scan is complete and budget remains, request one full review using the configured provider. A clean review of the parent does not cover the merge. |
| The current head has a clean result | End automated review for this head. Check CI and all feedback before signaling readiness. |
| A required head change uses the last available scan | A clean eighth result on this head is valid. For any further change, use the operator handoff below. |

For Codex the only request is a top-level comment containing exactly
`@codex review`. A push alone does not establish that another scan is due.
A missing summary on a newly opened PR is a pending opening review. An
ambiguous or failed provider response requires investigation before retrying.

## Operator handoff at the ceiling

Keep the issue In Progress with an explicit human wait while a required check
is red. Never request a ninth scan or mark a stale check successful. Record
the full head, current base, last reviewed SHA, eight scan results, outstanding
diff and evidence links. Use the same workpad for the decision and outcome.

1. Reconcile the latest develop and fix all findings. Review every change since
   the last reviewed SHA. For a merge inspect both parents and the conflict
   resolution with `git show --remerge-diff HEAD` and `git diff HEAD^1 HEAD`
   and `git diff HEAD^2 HEAD`. Record the commands, exact revisions and results.
2. Repeat the task tests and the feedback sweep. Verify the workspace check
   from GitHub Actions succeeded on this head, all conversations are resolved,
   and there is no hold, blocking feedback or other failed check. Confirm the
   sole exception would be the stale review caused by the changed commit.
3. The worker stops here. An operator may use the existing administrative
   exception only with explicit authorization for the specific PR and an
   independent local review of that exact head. Record who authorized it and
   the reviewed head. An issue edit, label, test log or review by the worker
   alone cannot authorize an exception.
4. Immediately recheck head, base, checks and feedback. Any drift invalidates
   the handoff. Require the expected head SHA in the merge operation. Leave
   the ruleset, review history and check conclusions intact. Verify the landed
   tree against the tested tree before closing the issue.

## Protected files and merge waits

For changes to CI or other protected files, the operator performs the merge
after a clean current-head review, successful required checks and a clear
feedback sweep. A normal protected-file handoff grants no exception to a
failed check. Workers never merge a protected PR.

On eligible PRs, use the trusted review-gated workflow. After signaling
readiness, return a checks wait. If the installed scheduler cannot observe a
base-only conflict, include one UTC `wake_at` ten minutes ahead for that head.
On resumption verify the actual merge or conflict. Never renew an unchanged
timer. Report a failed merge workflow with its run ID and reason. Ordinary CI
and review waits remain event-driven.
