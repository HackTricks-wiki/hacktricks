import contextlib
import io
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import merge_approved_prs as merger


def comment(body="merge", author="carlospolop"):
    return {"body": body, "user": {"login": author}}


def pr(number):
    return {"number": number, "title": "Documentation update", "user": {"login": "contributor"}}


def details(number, **changes):
    return dict(state="OPEN", isDraft=False, mergeable="MERGEABLE", headRefOid=f"head-{number}", **changes)


class ApprovalTests(unittest.TestCase):
    def test_only_the_authorized_whole_comment_approves(self):
        self.assertTrue(merger.is_merge_comment(comment(" MERGE\n")))
        for item in (comment(author="outsider"), comment("please merge"), comment("do not\nmerge")):
            with self.subTest(comment=item):
                self.assertFalse(merger.is_merge_comment(item))

    def test_comments_on_issues_do_not_trigger_merging(self):
        self.assertFalse(merger.should_handle_event("issue_comment", {"issue": {}, "comment": comment()}))
        event = {"issue": {"pull_request": {"url": "https://example.test/pr/1"}}, "comment": comment()}
        self.assertTrue(merger.should_handle_event("issue_comment", event))
        event["comment"] = comment("ordinary discussion")
        self.assertFalse(merger.should_handle_event("issue_comment", event))

    def test_completion_wakes_the_merger_but_its_own_completion_does_not(self):
        self.assertTrue(merger.should_handle_event("workflow_run", {
            "workflow_run": {"name": "Build Master", "status": "completed", "conclusion": "cancelled"},
        }))
        self.assertTrue(merger.should_handle_event("workflow_run", {
            "workflow_run": {"name": "PR Event", "status": "completed", "conclusion": "success"},
        }))
        self.assertFalse(merger.should_handle_event("workflow_run", {
            "workflow_run": {"name": merger.WORKFLOW_NAME, "status": "completed"},
        }))
        self.assertFalse(merger.should_handle_event("pull_request_target", {}))
        self.assertTrue(merger.should_handle_event("workflow_dispatch", {}))
        self.assertTrue(merger.should_handle_event("schedule", {}))
        self.assertFalse(merger.should_handle_event("push", {}))

    def test_research_title_exception_is_limited_to_the_authorized_author(self):
        item = {"title": "Research Update Enhanced: topic", "user": {"login": "carlospolop"}}
        self.assertTrue(merger.approved_by_title(item))
        item["user"]["login"] = "outsider"
        self.assertFalse(merger.approved_by_title(item))


class WorkflowActivityTests(unittest.TestCase):
    def test_reads_use_workflow_token_while_merges_keep_the_pat(self):
        response = SimpleNamespace(returncode=0, stderr="", stdout="{}")
        with (patch.dict(merger.os.environ, {"GH_TOKEN": "merge-pat", "GH_READ_TOKEN": "workflow-token"}),
              patch.object(merger.subprocess, "run", return_value=response) as request):
            merger.gh_json(["api", "example"])
            self.assertEqual(request.call_args.kwargs["env"]["GH_TOKEN"], "workflow-token")
            merger.merge_pr("owner/book", 1, "head")
            self.assertNotIn("env", request.call_args.kwargs)

    def test_translator_capacity_allows_one_running_and_no_waiting(self):
        def response(arguments):
            if "/jobs?" in arguments[1]:
                return {"total_count": 1, "jobs": [{"status": "in_progress"}]}
            status = arguments[1].split("status=")[1].split("&")[0]
            return {"total_count": 1, "workflow_runs": [{"id": 42}]} if status == "in_progress" else {"total_count": 0}
        with patch.object(merger, "gh_json", side_effect=response):
            self.assertTrue(merger.translator_has_capacity("owner/book"))

    def test_translator_capacity_blocks_queued_language_job(self):
        def response(arguments):
            if "/jobs?" in arguments[1]:
                return {"total_count": 2, "jobs": [{"status": "in_progress"}, {"status": "queued"}]}
            status = arguments[1].split("status=")[1].split("&")[0]
            return {"total_count": 1, "workflow_runs": [{"id": 42}]} if status == "in_progress" else {"total_count": 0}
        with patch.object(merger, "gh_json", side_effect=response), contextlib.redirect_stdout(io.StringIO()):
            self.assertFalse(merger.translator_has_capacity("owner/book"))

    def test_translator_capacity_fails_closed_if_language_jobs_are_missing(self):
        def response(arguments):
            if "/jobs?" in arguments[1]:
                return {"total_count": 2, "jobs": [{"status": "in_progress"}]}
            status = arguments[1].split("status=")[1].split("&")[0]
            return {"total_count": 1, "workflow_runs": [{"id": 42}]} if status == "in_progress" else {"total_count": 0}
        with patch.object(merger, "gh_json", side_effect=response), contextlib.redirect_stdout(io.StringIO()):
            self.assertFalse(merger.translator_has_capacity("owner/book"))

    def test_translator_capacity_retries_inconsistent_active_run_listing(self):
        calls = 0
        def response(arguments):
            nonlocal calls
            if "/jobs?" in arguments[1]:
                return {"total_count": 1, "jobs": [{"status": "in_progress"}]}
            status = arguments[1].split("status=")[1].split("&")[0]
            if status != "in_progress":
                return {"total_count": 0}
            calls += 1
            return {"total_count": 1, "workflow_runs": [] if calls == 1 else [{"id": 42}]}
        with patch.object(merger, "gh_json", side_effect=response), patch.object(merger.time, "sleep"):
            self.assertTrue(merger.translator_has_capacity("owner/book"))
        self.assertEqual(calls, 2)

    def test_translator_capacity_defers_when_active_run_listing_stays_inconsistent(self):
        def response(arguments):
            if "/jobs?" in arguments[1]:
                self.fail("An inconsistent active-run listing must defer before reading jobs")
            status = arguments[1].split("status=")[1].split("&")[0]
            return {"total_count": 1, "workflow_runs": []} if status == "in_progress" else {"total_count": 0}
        with patch.object(merger, "gh_json", side_effect=response), patch.object(merger.time, "sleep"), contextlib.redirect_stdout(io.StringIO()):
            self.assertFalse(merger.translator_has_capacity("owner/book"))

    def test_translator_capacity_blocks_any_queued_run_or_two_running(self):
        for blocked_status in ("queued", "waiting", "pending", "requested", "two_running"):
            def response(arguments):
                status = arguments[1].split("status=")[1].split("&")[0]
                count = 2 if status == "in_progress" and blocked_status == "two_running" else int(status == blocked_status)
                return {"total_count": count, "workflow_runs": [{"id": 42}]} if count == 1 and status == "in_progress" else {"total_count": count}
            with self.subTest(status=blocked_status), patch.object(merger, "gh_json", side_effect=response), contextlib.redirect_stdout(io.StringIO()):
                self.assertFalse(merger.translator_has_capacity("owner/book"))

    def test_translator_capacity_fails_closed_on_bad_api_response(self):
        with patch.object(merger, "gh_json", return_value={"workflow_runs": []}), contextlib.redirect_stdout(io.StringIO()):
            self.assertFalse(merger.translator_has_capacity("owner/book"))

    def test_failed_reads_and_invalid_json_are_not_treated_as_idle(self):
        failed = SimpleNamespace(returncode=1, stderr="API unavailable", stdout="")
        with patch.object(merger.subprocess, "run", return_value=failed), patch.object(merger.time, "sleep"), contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(RuntimeError, "API unavailable"):
                merger.gh_json(["api", "example"])
        invalid = SimpleNamespace(returncode=0, stderr="", stdout="not JSON")
        with patch.object(merger.subprocess, "run", return_value=invalid):
            with self.assertRaisesRegex(RuntimeError, "invalid JSON"):
                merger.gh_json(["api", "example"])


class MergeFlowTests(unittest.TestCase):
    def run_flow(self, prs, *, snapshots=None, comments=None, target_number=None, max_merges=1, capacity=True,
                 checks=True):
        def items(endpoint):
            if "/pulls?" in endpoint:
                return prs
            number = int(endpoint.split("/issues/")[1].split("/")[0])
            return (comments or {}).get(number, [comment()])

        def snapshot(repo, number):
            return (snapshots or {}).get(number, details(number))

        with (
            contextlib.redirect_stdout(io.StringIO()),
            patch.object(merger, "api_items", side_effect=items),
            patch.object(merger, "gh_json", return_value=next((item for item in prs if item["number"] == target_number), None)),
            patch.object(merger, "merge_details", side_effect=snapshot),
            patch.object(merger, "translator_has_capacity", return_value=capacity),
            patch.object(merger, "required_checks", return_value=()),
            patch.object(merger, "head_checks_pass", side_effect=checks if callable(checks) else lambda *_: checks),
            patch.object(merger, "merge_pr", return_value=True) as merge,
        ):
            count = merger.merge_approved("owner/book", max_merges=max_merges, target_number=target_number)
        return count, merge

    def test_comment_event_handles_its_pr_without_scanning_the_queue(self):
        count, merge = self.run_flow([pr(1), pr(2)], target_number=2)
        self.assertEqual(count, 1)
        merge.assert_called_once_with("owner/book", 2, "head-2")

    def test_batch_limit_is_respected(self):
        count, merge = self.run_flow([pr(1), pr(2), pr(3)], max_merges=2)
        self.assertEqual(count, 2)
        self.assertEqual([c.args[1] for c in merge.call_args_list], [1, 2])

    def test_busy_translator_prevents_merge(self):
        count, merge = self.run_flow([pr(1)], capacity=False)
        self.assertEqual(count, 0)
        merge.assert_not_called()

    def test_transient_translator_activity_read_error_defers_without_failing(self):
        with (
            contextlib.redirect_stdout(io.StringIO()),
            patch.object(merger, "api_items", side_effect=[[pr(1)], [comment()]]),
            patch.object(merger, "merge_details", return_value=details(1)),
            patch.object(merger, "required_checks", return_value=()),
            patch.object(merger, "head_checks_pass", return_value=True),
            patch.object(merger, "translator_has_capacity", side_effect=RuntimeError("temporary API inconsistency")),
            patch.object(merger, "merge_pr") as merge,
        ):
            self.assertEqual(merger.merge_approved("owner/book"), 0)
        merge.assert_not_called()

    def test_closed_draft_and_conflicting_prs_are_skipped(self):
        snapshots = {n: details(n) for n in (1, 2, 3)}
        snapshots[1]["state"] = "CLOSED"
        snapshots[2]["isDraft"] = True
        snapshots[3]["mergeable"] = "CONFLICTING"
        count, merge = self.run_flow([pr(1), pr(2), pr(3)], snapshots=snapshots)
        self.assertEqual(count, 0)
        merge.assert_not_called()

    def test_unknown_mergeability_uses_server_side_merge_guard(self):
        unknown = details(1)
        unknown["mergeable"] = "UNKNOWN"
        count, merge = self.run_flow([pr(1)], snapshots={1: unknown})
        self.assertEqual(count, 1)
        merge.assert_called_once_with("owner/book", 1, "head-1")

    def test_comment_verification_failure_never_merges(self):
        with (
            contextlib.redirect_stdout(io.StringIO()),
            patch.object(merger, "api_items", side_effect=[[pr(1)], RuntimeError("API unavailable")]),
            patch.object(merger, "merge_pr") as merge,
        ):
            self.assertEqual(merger.merge_approved("owner/book"), 0)
        merge.assert_not_called()

    def test_paginated_comments_can_authorize_a_pr(self):
        with patch.object(merger, "gh_json", return_value=[[comment(author="outsider")], [comment()]]):
            comments = merger.api_items("example")
        count, merge = self.run_flow([pr(1)], comments={1: comments})
        self.assertEqual(count, 1)
        merge.assert_called_once()

    def test_approval_queue_is_requested_oldest_first_on_every_page(self):
        with patch.object(merger, "api_items", return_value=[]) as request, contextlib.redirect_stdout(io.StringIO()):
            merger.merge_approved("owner/book")
        self.assertIn("sort=created&direction=asc", request.call_args.args[0])

    def test_unknown_mergeability_is_rechecked(self):
        unknown = details(1)
        unknown["mergeable"] = "UNKNOWN"
        ready = details(1)
        with patch.object(merger, "gh_json", side_effect=[unknown, ready]), patch.object(merger.time, "sleep"):
            self.assertEqual(merger.merge_details("owner/book", 1), ready)

    def test_head_change_during_merge_is_rejected(self):
        def server(arguments, **kwargs):
            supplied = arguments[arguments.index("--match-head-commit") + 1] if "--match-head-commit" in arguments else "new-head"
            return SimpleNamespace(returncode=0 if supplied == "new-head" else 1, stderr="Head changed")
        with patch.object(merger.subprocess, "run", side_effect=server), contextlib.redirect_stdout(io.StringIO()):
            self.assertFalse(merger.merge_pr("owner/book", 1, "old-head"))


    def test_failing_or_unverifiable_checks_skip_only_that_pr(self):
        def checks(repo, head, required=()):
            if head == "head-1":
                raise RuntimeError("API unavailable")
            return head == "head-3"
        count, merge = self.run_flow([pr(1), pr(2), pr(3)], checks=checks)
        self.assertEqual(count, 1)
        merge.assert_called_once_with("owner/book", 3, "head-3")

    def test_checks_are_read_for_the_head_that_is_merged(self):
        seen = []
        count, merge = self.run_flow([pr(1)], checks=lambda repo, head, required: seen.append(head) or True)
        self.assertEqual(seen, ["head-1"])
        merge.assert_called_once_with("owner/book", 1, "head-1")


def check(name, status="completed", conclusion="success"):
    return {"name": name, "status": status, "conclusion": conclusion if status == "completed" else None}


class HeadCheckTests(unittest.TestCase):
    def gate(self, runs, statuses=(), state="success", required=()):
        def response(arguments):
            if arguments[-1].endswith("/status"):
                return {"state": state if statuses else "pending", "statuses": list(statuses)}
            self.assertIn("/commits/abc123/check-runs?filter=latest", arguments[-1])
            return [{"total_count": len(runs), "check_runs": runs}]
        output = io.StringIO()
        with patch.object(merger, "gh_json", side_effect=response), contextlib.redirect_stdout(output):
            result = merger.head_checks_pass("owner/book", "abc123", required)
        return result, output.getvalue()

    def test_passed_validation_and_skipped_downstream_jobs_can_merge(self):
        runs = [check("signal"), check("Validate translation tools"),
                check("Translate (zh)", conclusion="skipped"), check("Audit", conclusion="neutral")]
        self.assertEqual(self.gate(runs)[0], True)

    def test_running_validation_defers(self):
        result, output = self.gate([check("signal"), check("Validate translation tools", status="in_progress")])
        self.assertFalse(result)
        self.assertIn("still running", output)
        self.assertFalse(self.gate([check("signal"), check("Validate translation tools", status="queued")])[0])

    def test_failed_cancelled_or_timed_out_validation_defers(self):
        for conclusion in ("failure", "cancelled", "timed_out", "action_required", "startup_failure", "stale"):
            with self.subTest(conclusion=conclusion):
                result, output = self.gate([check("signal"), check("Validate translation tools", conclusion=conclusion)])
                self.assertFalse(result)
                self.assertIn("did not pass", output)

    def test_no_checks_yet_or_only_skipped_checks_defer(self):
        self.assertFalse(self.gate([])[0])
        self.assertFalse(self.gate([check("Translate (zh)", conclusion="skipped")])[0])

    def test_commit_statuses_must_also_pass(self):
        self.assertTrue(self.gate([check("signal")], statuses=[{"state": "success"}])[0])
        self.assertFalse(self.gate([check("signal")], statuses=[{"state": "pending"}], state="pending")[0])
        self.assertFalse(self.gate([check("signal")], statuses=[{"state": "failure"}], state="failure")[0])

    def test_malformed_api_results_raise_instead_of_passing(self):
        for pages in ([{"total_count": 1}], [["not a page"]], {"check_runs": []}):
            with self.subTest(pages=pages), patch.object(merger, "gh_json", return_value=pages):
                with self.assertRaises(RuntimeError):
                    merger.head_checks_pass("owner/book", "abc123")
        def bad_status(arguments):
            return {"state": "success"} if arguments[-1].endswith("/status") else [{"check_runs": [check("signal")]}]
        with patch.object(merger, "gh_json", side_effect=bad_status), self.assertRaises(RuntimeError):
            merger.head_checks_pass("owner/book", "abc123")


    def test_required_validator_is_passed_to_the_head_check(self):
        seen = []
        prs = [dict(pr(1), base={"ref": "master"})]
        with (
            contextlib.redirect_stdout(io.StringIO()),
            patch.object(merger, "api_items", side_effect=lambda endpoint: [comment()]),
            patch.object(merger, "merge_details", return_value=details(1)),
            patch.object(merger, "required_checks", side_effect=lambda repo, n, base: seen.append((n, base)) or (merger.VALIDATOR_CHECK,)),
            patch.object(merger, "head_checks_pass", side_effect=lambda repo, head, required: seen.append((head, required)) or False),
            patch.object(merger, "translator_has_capacity", return_value=True),
            patch.object(merger, "merge_pr") as merge,
        ):
            merger.api_items.side_effect = [prs, [comment()]]
            self.assertEqual(merger.merge_approved("owner/book"), 0)
        self.assertEqual(seen, [(1, "master"), ("head-1", (merger.VALIDATOR_CHECK,))])
        merge.assert_not_called()


class RequiredValidatorTests(unittest.TestCase):
    WORKFLOW = """name: Translator All
on:
  push:
    branches:
      - master
    paths-ignore:
      - 'docs/**'
  pull_request:
    branches: [master]
    paths:
      - 'src/**'
      - 'scripts/translation*.py'
      # tools
      - "theme/book.js"
      - '!src/ignored/**'
  workflow_dispatch:
    inputs: {}
"""

    def required(self, names, base="master"):
        files = [{"filename": name} for name in names]
        with (patch.object(merger, "api_items", return_value=files),
              patch.object(merger.Path, "read_text", return_value=self.WORKFLOW)):
            return merger.required_checks("owner/book", 7, base)

    def test_reads_only_the_pull_request_paths(self):
        self.assertEqual(merger.pull_request_paths(self.WORKFLOW),
                         ["src/**", "scripts/translation*.py", "theme/book.js", "!src/ignored/**"])
        with self.assertRaises(RuntimeError):
            merger.pull_request_paths("on:\n  pull_request:\n    branches: [master]\n")

    def test_github_glob_rules(self):
        self.assertTrue(merger.paths_match(["src/**"], ["src/a/b/c.md"]))
        self.assertTrue(merger.paths_match(["scripts/translation*.py"], ["scripts/translation_quality.py"]))
        self.assertFalse(merger.paths_match(["scripts/translation*.py"], ["scripts/sub/translation.py"]))
        self.assertFalse(merger.paths_match(["scripts/translator.py"], ["scripts/translatorXpy"]))
        self.assertTrue(merger.paths_match(["**/README.md"], ["README.md"]))
        self.assertFalse(merger.paths_match(["src/**", "!src/ignored/**"], ["src/ignored/a.md"]))

    def test_paths_that_start_the_validator_require_it(self):
        self.assertEqual(self.required(["src/page.md"]), (merger.VALIDATOR_CHECK,))
        self.assertEqual(self.required(["README.md", "theme/book.js"]), (merger.VALIDATOR_CHECK,))

    def test_other_paths_and_bases_do_not_require_it(self):
        self.assertEqual(self.required(["scripts/merge_approved_prs.py", ".github/workflows/pr_event.yml"]), ())
        self.assertEqual(self.required(["src/ignored/a.md"]), ())
        self.assertEqual(self.required(["src/page.md"], base="release"), ())

    def test_renamed_files_count_by_their_old_path(self):
        files = [{"filename": "notes/page.md", "previous_filename": "src/page.md"}]
        with (patch.object(merger, "api_items", return_value=files),
              patch.object(merger.Path, "read_text", return_value=self.WORKFLOW)):
            self.assertEqual(merger.required_checks("owner/book", 7, "master"), (merger.VALIDATOR_CHECK,))

    def test_unlisted_or_unreadable_files_fail_closed(self):
        self.assertEqual(self.required(["other.txt"] * merger.MAX_LISTED_FILES), (merger.VALIDATOR_CHECK,))
        with patch.object(merger, "api_items", return_value=[{"name": "x"}]), self.assertRaises(RuntimeError):
            merger.required_checks("owner/book", 7, "master")

    def test_repository_workflow_requires_the_validator_for_book_pages(self):
        filters = merger.pull_request_paths(merger.VALIDATOR_WORKFLOW.read_text(encoding="utf-8"))
        self.assertTrue(merger.paths_match(filters, ["src/README.md"]))
        self.assertFalse(merger.paths_match(filters, ["scripts/merge_approved_prs.py"]))


class RequiredCheckGateTests(HeadCheckTests):
    def test_absent_validator_defers_even_when_other_checks_passed(self):
        result, output = self.gate([check("signal")], required=(merger.VALIDATOR_CHECK,))
        self.assertFalse(result)
        self.assertIn("Required check not reported", output)

    def test_pending_or_failed_validator_defers(self):
        for run in (check(merger.VALIDATOR_CHECK, status="in_progress"),
                    check(merger.VALIDATOR_CHECK, conclusion="failure"),
                    check(merger.VALIDATOR_CHECK, conclusion="skipped")):
            with self.subTest(run=run):
                self.assertFalse(self.gate([check("signal"), run], required=(merger.VALIDATOR_CHECK,))[0])

    def test_successful_validator_on_the_head_allows_merge(self):
        runs = [check("signal"), check(merger.VALIDATOR_CHECK), check("Translate (zh)", conclusion="skipped")]
        self.assertTrue(self.gate(runs, required=(merger.VALIDATOR_CHECK,))[0])


if __name__ == "__main__":
    unittest.main()
