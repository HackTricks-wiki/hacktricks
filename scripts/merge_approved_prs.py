#!/usr/bin/env python3
"""Merge verified, approved PRs as soon as their approvals arrive."""

import json
import os
import re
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
# The translator workflow validates PRs that touch its pull_request paths.
# Its check run can appear a few seconds after a push, so for those PRs the
# merger waits for it by name instead of trusting the checks that exist.
VALIDATOR_WORKFLOW = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "translate_all.yml"
VALIDATOR_CHECK = "Validate translation tools"
VALIDATOR_BASE = "master"
# GitHub lists at most 3000 changed files for a PR.
MAX_LISTED_FILES = 3000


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


def pull_request_paths(workflow_text):
    """Return the pull_request path filters of a workflow file."""
    paths = []
    in_trigger = in_paths = False
    for line in workflow_text.splitlines():
        if re.fullmatch(r"  pull_request:\s*", line):
            in_trigger = True
            continue
        if not in_trigger:
            continue
        if re.match(r"  \S", line) or re.match(r"\S", line):
            break
        if re.fullmatch(r"    paths:\s*", line):
            in_paths = True
            continue
        if in_paths:
            item = re.fullmatch(r"\s+- (['\"]?)(.+?)\1\s*", line)
            if item:
                paths.append(item.group(2))
            elif line.strip() and not line.strip().startswith("#"):
                in_paths = False
    if not paths:
        raise RuntimeError("Cannot read the pull_request paths of the translator workflow")
    return paths


def glob_regex(pattern):
    """Translate a GitHub Actions path filter into a regular expression."""
    parts = re.split(r"(\*\*/?|\*|\?)", pattern)
    table = {"**/": "(?:.*/)?", "**": ".*", "*": "[^/]*", "?": "[^/]"}
    return re.compile("".join(table.get(part, re.escape(part)) for part in parts) + r"\Z")


def paths_match(filters, names):
    """Return True when GitHub would start the workflow for these changed files."""
    for name in names:
        matched = False
        for pattern in filters:
            negated = pattern.startswith("!")
            if glob_regex(pattern[1:] if negated else pattern).match(name):
                matched = not negated
        if matched:
            return True
    return False


def required_checks(repo, number, base_ref):
    """Name the checks that must pass because the PR's files start them."""
    if base_ref != VALIDATOR_BASE:
        return ()
    files = api_items(f"repos/{repo}/pulls/{number}/files?per_page=100")
    if len(files) >= MAX_LISTED_FILES:
        return (VALIDATOR_CHECK,)
    names = []
    for item in files:
        if not isinstance(item, dict) or not isinstance(item.get("filename"), str):
            raise RuntimeError("Expected changed files in GitHub API results")
        names.append(item["filename"])
        if isinstance(item.get("previous_filename"), str):
            names.append(item["previous_filename"])
    filters = pull_request_paths(VALIDATOR_WORKFLOW.read_text(encoding="utf-8"))
    return (VALIDATOR_CHECK,) if paths_match(filters, names) else ()


def head_checks_pass(repo, head_sha, required=()):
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
    succeeded = {run.get("name") for run in runs if run.get("conclusion") == "success"}
    missing = [name for name in required if name not in succeeded]
    if missing:
        print(f"Required check not reported as successful on {head_sha[:12]}: {', '.join(missing)}; deferring merge.", flush=True)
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
            required = required_checks(repo, number, (pr.get("base") or {}).get("ref", VALIDATOR_BASE))
            checks_pass = head_checks_pass(repo, details["headRefOid"], required)
        except (RuntimeError, OSError) as error:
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
