#!/usr/bin/env python3
"""Merge verified, approved PRs as soon as their approvals arrive."""

import json
import os
import subprocess
import sys
import time
from pathlib import Path


AUTHORIZED_USER = "carlospolop"
WORKFLOW_NAME = "Auto Merge Approved PRs"
TRANSLATOR_WAITING_STATUSES = ("queued", "waiting", "pending", "requested")
# A skipped job is a job whose condition did not apply to this PR, and a
# neutral check reports information only. Every other conclusion blocks.
PASSING_CONCLUSIONS = ("success", "skipped", "neutral")


def is_merge_comment(comment):
    return (
        comment.get("user", {}).get("login") == AUTHORIZED_USER
        and comment.get("body", "").strip().casefold() == "merge"
    )


def should_handle_event(name, event):
    if name == "issue_comment":
        return bool(event.get("issue", {}).get("pull_request")) and is_merge_comment(
            event.get("comment", {})
        )
    if name == "workflow_run":
        run = event.get("workflow_run", {})
        return run.get("status") == "completed" and run.get("name") != WORKFLOW_NAME
    return name in ("workflow_dispatch", "schedule")


def gh_json(arguments):
    read_token = os.environ.get("GH_READ_TOKEN")
    read_env = {**os.environ, "GH_TOKEN": read_token} if read_token else None
    for attempt in range(1, 6):
        result = subprocess.run(
            ["gh", *arguments], capture_output=True, text=True, check=False, env=read_env
        )
        if result.returncode == 0:
            try:
                return json.loads(result.stdout)
            except json.JSONDecodeError as error:
                raise RuntimeError("GitHub CLI returned invalid JSON") from error
        if attempt == 5:
            raise RuntimeError(result.stderr.strip() or "GitHub CLI request failed")
        print(f"GitHub request failed; retrying ({attempt}/5)", flush=True)
        time.sleep(2 * attempt)


def api_pages(endpoint):
    pages = gh_json(["api", "--paginate", "--slurp", endpoint])
    if not isinstance(pages, list):
        raise RuntimeError("Expected paginated GitHub API results")
    return pages


def api_items(endpoint):
    pages = api_pages(endpoint)
    if not all(isinstance(page, list) for page in pages):
        raise RuntimeError("Expected lists in paginated GitHub API results")
    return [item for page in pages for item in page]


def translator_has_capacity(repo):
    """Allow one merge only while no translation is queued for replacement."""
    counts = {}
    active_run = None
    for status in ("in_progress", *TRANSLATOR_WAITING_STATUSES):
        result = gh_json(["api", f"repos/{repo}/actions/workflows/translate_all.yml/runs?status={status}&per_page=1"])
        count = result.get("total_count") if isinstance(result, dict) else None
        if type(count) is not int or count < 0:
            print(f"Cannot verify translator {status} count; deferring merge.", flush=True)
            return False
        counts[status] = count
        if status == "in_progress" and count == 1:
            for attempt in range(3):
                runs = result.get("workflow_runs")
                if isinstance(runs, list) and len(runs) == 1 and type(runs[0].get("id")) is int:
                    active_run = runs[0]["id"]
                    break
                if attempt == 2:
                    print("Cannot verify active translator run; deferring merge.", flush=True)
                    return False
                time.sleep(1)
                result = gh_json(["api", f"repos/{repo}/actions/workflows/translate_all.yml/runs?status={status}&per_page=1"])
                if result.get("total_count") != 1:
                    print("Translator activity changed during verification; retry later.", flush=True)
                    return False
    running = counts["in_progress"]
    waiting = sum(counts[status] for status in TRANSLATOR_WAITING_STATUSES)
    if waiting or running > 1:
        print(f"Translator capacity unavailable: {running} running, {waiting} waiting; retry after translation completes.", flush=True)
        return False
    if active_run is not None:
        for attempt in range(3):
            jobs = gh_json(["api", f"repos/{repo}/actions/runs/{active_run}/jobs?per_page=100"])
            listed = jobs.get("jobs") if isinstance(jobs, dict) else None
            if isinstance(listed, list) and jobs.get("total_count") == len(listed):
                break
            if attempt == 2:
                print("Cannot verify all active translator jobs; deferring merge.", flush=True)
                return False
            time.sleep(1)
        if any(job.get("status") not in ("in_progress", "completed") for job in listed):
            print("Translator has queued language jobs; retry after translation completes.", flush=True)
            return False
    return True


def head_checks_pass(repo, head_sha):
    """Allow a merge only when every check on the exact head commit passed.

    A "merge" comment can arrive before the checks of a new push finish, so
    the approval alone is not enough. Checks that are still running, failed,
    or not created yet defer the merge. The merger runs again when a check
    workflow completes, so a deferred PR is picked up later.
    """
    runs = []
    for page in api_pages(f"repos/{repo}/commits/{head_sha}/check-runs?filter=latest&per_page=100"):
        listed = page.get("check_runs") if isinstance(page, dict) else None
        if not isinstance(listed, list):
            raise RuntimeError("Expected check runs in GitHub API results")
        runs.extend(listed)
    status = gh_json(["api", f"repos/{repo}/commits/{head_sha}/status"])
    statuses = status.get("statuses") if isinstance(status, dict) else None
    if not isinstance(statuses, list):
        raise RuntimeError("Expected commit statuses in GitHub API results")

    pending = sorted(str(run.get("name")) for run in runs if run.get("status") != "completed")
    failed = sorted(
        f"{run.get('name')}={run.get('conclusion')}"
        for run in runs
        if run.get("status") == "completed" and run.get("conclusion") not in PASSING_CONCLUSIONS
    )
    if statuses and status.get("state") != "success":
        failed.append(f"commit status={status.get('state')}")
    if pending:
        print(f"Checks still running on {head_sha[:12]}: {', '.join(pending)}; deferring merge.", flush=True)
        return False
    if failed:
        print(f"Checks did not pass on {head_sha[:12]}: {', '.join(failed)}; deferring merge.", flush=True)
        return False
    if not any(run.get("conclusion") == "success" for run in runs):
        print(f"No successful check on {head_sha[:12]} yet; deferring merge.", flush=True)
        return False
    return True


def approved_by_title(pr):
    return (
        pr.get("user", {}).get("login") == AUTHORIZED_USER
        and pr.get("title", "").startswith("Research Update Enhanced")
    )


def merge_details(repo, number):
    for attempt in range(3):
        details = gh_json([
            "pr", "view", str(number), "--repo", repo,
            "--json", "state,isDraft,mergeable,headRefOid",
        ])
        if details["state"] != "OPEN" or details["isDraft"] or details["mergeable"] != "UNKNOWN":
            return details
        if attempt < 2:
            time.sleep(1)
    return details


def merge_pr(repo, number, head_sha):
    result = subprocess.run([
        "gh", "pr", "merge", str(number), "--repo", repo,
        "--merge", "--delete-branch", "--match-head-commit", head_sha,
    ], capture_output=True, text=True, check=False)
    if result.returncode:
        print(f"PR #{number} was not merged: {result.stderr.strip()}", flush=True)
        return False
    print(f"Merged PR #{number}", flush=True)
    return True


def merge_approved(repo, max_merges=1, target_number=None):
    prs = ([gh_json(["api", f"repos/{repo}/pulls/{target_number}"])] if target_number else
           api_items(f"repos/{repo}/pulls?state=open&sort=created&direction=asc&per_page=100"))
    merged = 0
    for pr in prs:
        if merged >= max_merges:
            break
        if pr.get("draft"):
            continue
        number = pr["number"]
        try:
            if not approved_by_title(pr):
                comments = api_items(f"repos/{repo}/issues/{number}/comments?per_page=100")
                if not any(is_merge_comment(comment) for comment in comments):
                    continue
            details = merge_details(repo, number)
        except RuntimeError as error:
            print(f"Cannot verify PR #{number}; skipping: {error}", flush=True)
            continue
        if details["state"] != "OPEN" or details["isDraft"]:
            continue
        if details["mergeable"] == "CONFLICTING":
            print(f"Skipping PR #{number}: {details['mergeable']}", flush=True)
            continue
        if details["mergeable"] == "UNKNOWN":
            print(f"GitHub has not calculated PR #{number}'s mergeability; checking with the server-side merge operation.", flush=True)
        try:
            checks_pass = head_checks_pass(repo, details["headRefOid"])
        except RuntimeError as error:
            print(f"Cannot verify PR #{number}'s checks; deferring merge: {error}", flush=True)
            continue
        if not checks_pass:
            continue
        try:
            capacity = translator_has_capacity(repo)
        except RuntimeError as error:
            print(f"Cannot verify translator capacity; deferring merge: {error}", flush=True)
            break
        if not capacity:
            break
        if merge_pr(repo, number, details["headRefOid"]):
            merged += 1
    print(f"Merged {merged} approved PR(s).", flush=True)
    return merged


def main():
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text())
    if not should_handle_event(os.environ["GITHUB_EVENT_NAME"], event):
        print("Event does not request an approval check.")
        return 0
    repo = os.environ["GITHUB_REPOSITORY"]
    event_name = os.environ["GITHUB_EVENT_NAME"]
    # A pending comment run can be replaced by a later one in the global merger
    # concurrency group. Scan all approvals so that neither comment is lost.
    target_number = None
    if event_name == "workflow_dispatch":
        target_number = int(event.get("inputs", {}).get("pr") or 0) or None
    merge_approved(repo, target_number=target_number)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (RuntimeError, KeyError, OSError, ValueError) as error:
        print(f"Merger stopped without bypassing verification: {error}", file=sys.stderr)
        sys.exit(1)
