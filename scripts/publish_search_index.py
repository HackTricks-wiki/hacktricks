#!/usr/bin/env python3
"""Publish search index files to the shared hacktricks-searchindex repository.

Many jobs write to the master branch of that repository at the same time:
one job per language in this book, one per language in the main HackTricks
book, and the English builds of both. Each job changes only its own files.

Every attempt builds a new commit from the current remote master (that commit
keeps all other files) and pushes it with --force-with-lease. The push only
succeeds if master still points to the commit the new one was built from, so
a writer can never overwrite a file that another writer published in the
meantime. When master moved, or GitHub returned a temporary error, the job
waits a random, growing delay and tries again until the deadline.

--reset-history makes a commit without parents. The English build of
HackTricks Cloud uses it to keep the repository small. It has the same lease,
so it also never drops a file that another job just pushed.
"""

from __future__ import annotations

import argparse
import os
import random
import subprocess
import sys
import tempfile
import time

BRANCH = "master"


def git(repo: str, *args: str, data: bytes | None = None, check: bool = True,
        index: str | None = None) -> subprocess.CompletedProcess:
    env = {**os.environ, "GIT_INDEX_FILE": index} if index else None
    return subprocess.run(
        ["git", "-C", repo, *args],
        input=data,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=check,
    )


def out(repo: str, *args: str, data: bytes | None = None, index: str | None = None) -> str:
    return git(repo, *args, data=data, index=index).stdout.decode().strip()


def build_commit(repo: str, base: str | None, files: list[tuple[str, str]], message: str,
                 reset_history: bool) -> str | None:
    """Return a commit with ``files`` on top of ``base``, or None if nothing changes."""
    index = os.path.join(repo, ".git", "publish-index")
    git(repo, "read-tree", base + "^{tree}" if base else "--empty", index=index)
    for source, dest in files:
        blob = out(repo, "hash-object", "-w", "--", source)
        git(repo, "update-index", "--add", "--cacheinfo", f"100644,{blob},{dest}", index=index)
    tree = out(repo, "write-tree", index=index)
    if base and tree == out(repo, "rev-parse", base + "^{tree}"):
        return None
    parents = [] if reset_history or not base else ["-p", base]
    return out(repo, "commit-tree", tree, *parents, data=message.encode())


def remote_master(repo: str) -> str | None:
    """Fetch the remote master and return its commit, or None for an empty repository."""
    listing = out(repo, "ls-remote", "origin", "refs/heads/" + BRANCH)
    if not listing:
        return None
    git(repo, "fetch", "--quiet", "--depth", "1", "origin", "refs/heads/" + BRANCH)
    return out(repo, "rev-parse", "FETCH_HEAD")


def publish(url: str, files: list[tuple[str, str]], message: str, *, reset_history: bool = False,
            deadline_seconds: float = 1500, max_delay: float = 60, workdir: str | None = None,
            sleep=time.sleep) -> str:
    # git runs inside the work repository, so relative sources must be resolved first.
    files = [(os.path.abspath(source), dest) for source, dest in files]
    for source, _ in files:
        if not os.path.isfile(source):
            raise SystemExit(f"Missing search index file: {source}")
    repo = workdir or tempfile.mkdtemp(prefix="searchindex-publish-")
    git(repo, "init", "--quiet")
    git(repo, "config", "user.name", "GitHub Actions")
    git(repo, "config", "user.email", "github-actions@github.com")
    git(repo, "remote", "add", "origin", url, check=False)

    names = ", ".join(dest for _, dest in files)
    deadline = time.monotonic() + deadline_seconds
    attempt = 0
    while True:
        attempt += 1
        try:
            base = remote_master(repo)
            commit = build_commit(repo, base, files, message, reset_history)
            if commit is None:
                print(f"{names}: already published")
                return "unchanged"
            lease = f"--force-with-lease=refs/heads/{BRANCH}:{base or ''}"
            git(repo, "push", "--quiet", lease, "origin", f"{commit}:refs/heads/{BRANCH}")
            print(f"{names}: published on attempt {attempt}")
            return commit
        except subprocess.CalledProcessError as error:
            reason = (error.stderr or b"").decode(errors="replace").strip().splitlines()
            reason = reason[-1] if reason else f"git exited with {error.returncode}"
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise SystemExit(f"{names}: could not publish after {attempt} attempts: {reason}")
        # Random delays spread out writers that failed at the same moment.
        delay = min(max_delay, 2 ** min(attempt, 10)) * random.uniform(0.5, 1.0)
        delay = min(delay, remaining)
        print(f"{names}: attempt {attempt} failed ({reason}); retrying in {delay:.0f}s")
        sleep(delay)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repo", required=True, help="Remote URL of the search index repository")
    parser.add_argument("--file", action="append", required=True, metavar="SOURCE=DEST",
                        help="Local file and its path in the repository")
    parser.add_argument("--message", required=True)
    parser.add_argument("--reset-history", action="store_true")
    parser.add_argument("--deadline-seconds", type=float, default=1500)
    args = parser.parse_args()
    files = []
    for item in args.file:
        source, sep, dest = item.partition("=")
        if not sep or not dest:
            parser.error(f"--file must be SOURCE=DEST: {item}")
        files.append((source, dest))
    publish(args.repo, files, args.message, reset_history=args.reset_history,
            deadline_seconds=args.deadline_seconds)


if __name__ == "__main__":
    sys.exit(main())
