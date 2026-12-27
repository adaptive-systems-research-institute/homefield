"""Exercise the read-only handoff and the independent trusted check decision."""
import json
import unittest
from unittest.mock import patch

import review_gate as gate


class ReviewHandoff(unittest.TestCase):
    def setUp(self):
        self.head = "b" * 40
        self.pr = dict(
            state="OPEN", baseRefName="develop", headRefOid=self.head,
            isDraft=False, isCrossRepository=False, reviewDecision=None,
            mergeStateStatus="BLOCKED",
        )
        for key in ("labels", "comments", "reviews", "latestReviews", "reviewThreads"):
            self.pr[key] = {"nodes": [], "pageInfo": {"hasNextPage": False}}
        self.ci = dict(name="workspace", head_sha=self.head, app={"id": gate.ACTIONS_APP},
                       status="completed", conclusion="success")
        self.code = dict(commit_sha="a" * 40, status="completed", has_any_findings=False,
                         has_unresolved_findings=False)

    def evaluate(self, requests=0, pending=False):
        summary = gate.SUMMARY + "\n<!-- codex-review-state:v1 " + json.dumps(
            {"code_review": self.code}
        ) + " -->"
        comments = [dict(id=1, updated_at="2026-12-27T12:00:00Z", body=summary,
                         performed_via_github_app={"id": gate.CODEX_APP},
                         user={"id": gate.CODEX_BOT, "type": "Bot"})]
        for index in range(requests):
            comments.append(dict(id=index + 2, user={"id": 1}, body="@codex review",
                                 updated_at="2026-12-27T13:00:00Z" if pending else "2026-12-27T11:00:00Z"))
        self.pr["comments"]["nodes"] = [
            dict(fullDatabaseId=str(c["id"]), updatedAt=c["updated_at"],
                 lastEditedAt=None, isMinimized=False) for c in comments
        ]
        reason, _ = gate.review(self.pr, comments)
        return reason, gate.review_step(self.pr, comments, reason, [self.ci], ["workspace"])

    def test_integration_requires_one_new_review(self):
        reason, step = self.evaluate(6)
        self.assertEqual(reason, "stale review")
        self.assertIn("one fresh scan", step)
        self.assertEqual(self.evaluate(7, pending=True)[1], "await review")
        self.code["status"] = "running"
        self.assertEqual(self.evaluate(6)[1], "await review")
        self.code.update(status="completed", commit_sha=self.head)
        self.assertEqual(self.evaluate(7)[0], None)
        self.assertIn("review complete", self.evaluate(7)[1])
        self.assertEqual(self.evaluate(8)[0], "scan limit")

    def test_local_review_cannot_turn_stale_evidence_green(self):
        reason, step = self.evaluate(7)
        self.assertEqual(reason, "stale review")
        self.assertIn("operator review required", step)
        with patch.object(gate, "api") as api:
            gate.publish("repos/example/project", 42, self.head, [], reason)
            self.assertEqual(api.call_args.args[2]["conclusion"], "failure")
        self.ci["head_sha"] = "a" * 40
        self.assertIn("verify required CI", self.evaluate(7)[1])

    def test_no_rescan_on_uncertain_or_unresolved_evidence(self):
        self.code["status"] = "failed"
        self.assertIn("verify review evidence", self.evaluate()[1])
        self.code["status"] = "completed"
        self.pr["reviewThreads"]["nodes"] = [{"isResolved": False}]
        self.assertEqual(self.evaluate(7)[0], "unresolved thread")
        self.pr["reviewThreads"]["nodes"] = []
        self.pr["reviews"]["pageInfo"]["hasNextPage"] = True
        self.assertEqual(self.evaluate()[0], "incomplete evidence")

    def test_integrate_before_review_and_honor_holds(self):
        for state in ("DIRTY", "BEHIND"):
            self.pr["mergeStateStatus"] = state
            self.assertIn("integrate develop", self.evaluate()[1])
        for hold in ("human-review", "do-not-merge"):
            self.pr["labels"]["nodes"] = [{"name": hold}]
            self.assertEqual(self.evaluate(7)[1], "hold")
