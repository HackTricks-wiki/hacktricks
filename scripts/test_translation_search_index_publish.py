"""Concurrency tests for scripts/publish_search_index.py (same file as in hacktricks-cloud)."""

import os
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(__file__))
import publish_search_index as psi  # noqa: E402


def run(*args, cwd=None):
    return subprocess.run(args, cwd=cwd, check=True, stdout=subprocess.PIPE).stdout.decode().strip()


class PublishSearchIndexTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        self.remote = os.path.join(self.root, "remote.git")
        run("git", "init", "--quiet", "--bare", "--initial-branch=master", self.remote)
        self.url = "file://" + self.remote

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name, text):
        path = os.path.join(self.root, "src", name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as handle:
            handle.write(text)
        return path

    def remote_files(self):
        names = run("git", "--git-dir", self.remote, "ls-tree", "--name-only", "master").split()
        return {n: run("git", "--git-dir", self.remote, "show", "master:" + n) for n in names}

    def publish(self, name, text, **kwargs):
        source = self.write(name + ".src", text)
        kwargs.setdefault("sleep", lambda _: None)
        return psi.publish(self.url, [(source, name)], "update " + name,
                           workdir=tempfile.mkdtemp(dir=self.root), **kwargs)

    def test_first_publish_and_unchanged_republish(self):
        self.publish("searchindex-cloud-en.js.gz", "en")
        self.assertEqual(self.publish("searchindex-cloud-en.js.gz", "en"), "unchanged")
        self.assertEqual(self.remote_files(), {"searchindex-cloud-en.js.gz": "en"})

    def test_concurrent_writers_and_history_resets_lose_no_file(self):
        self.publish("searchindex-cloud-en.js.gz", "old en")
        languages = [f"searchindex-cloud-{n:02d}.js.gz" for n in range(16)]
        jobs = [(name, "new " + name, False) for name in languages]
        jobs.insert(5, ("searchindex-cloud-en.js.gz", "new en", True))
        jobs.insert(12, ("searchindex-book-en.js.gz", "book en", False))
        with ThreadPoolExecutor(max_workers=len(jobs)) as pool:
            list(pool.map(lambda job: self.publish(job[0], job[1], reset_history=job[2],
                                                   deadline_seconds=120), jobs))
        expected = {name: text for name, text, _ in jobs}
        self.assertEqual(self.remote_files(), expected)

    def test_relative_source_paths_are_read_from_the_caller_directory(self):
        self.write("book/searchindex.js.gz.enc", "relative")
        cwd = os.getcwd()
        os.chdir(os.path.join(self.root, "src"))
        try:
            psi.publish(self.url, [("book/searchindex.js.gz.enc", "searchindex-cloud-hi.js.gz")],
                        "update hi", workdir=tempfile.mkdtemp(dir=self.root),
                        deadline_seconds=60, sleep=lambda _: None)
        finally:
            os.chdir(cwd)
        self.assertEqual(self.remote_files(), {"searchindex-cloud-hi.js.gz": "relative"})

    def test_automatic_workdir_is_removed_after_publish_or_failure(self):
        source = self.write("index.src", "index")
        files = [(source, "index.js.gz")]
        created = []
        real_mkdtemp = tempfile.mkdtemp

        def tracked_mkdtemp(suffix=None, prefix=None, dir=None):
            path = real_mkdtemp(suffix=suffix, prefix=prefix, dir=self.root)
            created.append(path)
            return path

        with patch.object(psi.tempfile, "mkdtemp", tracked_mkdtemp):
            psi.publish(self.url, files, "publish")
            self.assertEqual(psi.publish(self.url, files, "republish"), "unchanged")
            with self.assertRaises(SystemExit):
                psi.publish(self.url, files, "deadline", deadline_seconds=0)
        self.assertEqual(len(created), 3)
        for path in created:
            with self.subTest(path=path):
                self.assertFalse(os.path.exists(path))
        self.assertEqual(self.remote_files(), {"index.js.gz": "index"})

    def test_caller_supplied_workdir_is_preserved(self):
        source = self.write("index.src", "index")
        workdir = tempfile.mkdtemp(dir=self.root)
        psi.publish(self.url, [(source, "index.js.gz")], "publish", workdir=workdir)
        self.assertTrue(os.path.isdir(os.path.join(workdir, ".git")))
        with self.assertRaises(SystemExit):
            psi.publish(self.url, [(source, "index.js.gz")], "deadline", workdir=workdir,
                        deadline_seconds=0)
        self.assertTrue(os.path.isdir(os.path.join(workdir, ".git")))

    def test_reset_history_keeps_other_files_and_drops_parents(self):
        self.publish("searchindex-cloud-es.js.gz", "es")
        self.publish("searchindex-cloud-en.js.gz", "en", reset_history=True)
        self.assertEqual(run("git", "--git-dir", self.remote, "rev-list", "--count", "master"), "1")
        self.assertEqual(self.remote_files(), {"searchindex-cloud-es.js.gz": "es",
                                               "searchindex-cloud-en.js.gz": "en"})

    def test_stale_base_is_rejected_and_retried(self):
        self.publish("searchindex-cloud-es.js.gz", "es")
        real_remote_master = psi.remote_master
        calls = []

        def stale_once(repo, deadline):
            base = real_remote_master(repo, deadline)
            if not calls:
                calls.append(base)
                # Another writer publishes after this job read master.
                self.publish("searchindex-cloud-fr.js.gz", "fr")
            return base

        psi.remote_master = stale_once
        try:
            delays = []
            self.publish("searchindex-cloud-de.js.gz", "de", sleep=delays.append)
        finally:
            psi.remote_master = real_remote_master
        self.assertEqual(len(delays), 1)
        self.assertEqual(set(self.remote_files()), {"searchindex-cloud-es.js.gz",
                                                    "searchindex-cloud-fr.js.gz",
                                                    "searchindex-cloud-de.js.gz"})

    def test_missing_source_and_local_errors_stop_without_retries(self):
        delays = []
        with self.assertRaises(SystemExit):
            psi.publish(self.url, [(os.path.join(self.root, "missing"), "x")], "m",
                        workdir=tempfile.mkdtemp(dir=self.root), sleep=delays.append)
        source = self.write("x", "x")
        real_git = psi.git

        def broken_hash(repo, *args, **kwargs):
            if args[0] == "hash-object":
                raise subprocess.CalledProcessError(128, args, stderr=b"fatal: cannot hash")
            return real_git(repo, *args, **kwargs)

        with patch.object(psi, "git", broken_hash), self.assertRaises(SystemExit) as raised:
            psi.publish(self.url, [(source, "x")], "m", workdir=tempfile.mkdtemp(dir=self.root),
                        sleep=delays.append)
        self.assertIn("cannot hash", str(raised.exception))
        self.assertEqual(delays, [])

    def test_hung_network_step_cannot_pass_the_deadline(self):
        self.publish("searchindex-cloud-es.js.gz", "es")
        source = self.write("de", "de")
        real_git = psi.git
        for command in ("ls-remote", "fetch", "push"):
            with self.subTest(command=command):
                def hanging(repo, *args, timeout=None, **kwargs):
                    if args[0] == command:
                        # A connection that never answers.
                        return subprocess.run(["sleep", "60"], timeout=timeout, check=True)
                    return real_git(repo, *args, timeout=timeout, **kwargs)

                start = time.monotonic()
                with patch.object(psi, "git", hanging), self.assertRaises(SystemExit) as raised:
                    psi.publish(self.url, [(source, "searchindex-cloud-de.js.gz")], "de",
                                deadline_seconds=2, workdir=tempfile.mkdtemp(dir=self.root),
                                sleep=time.sleep)
                self.assertLess(time.monotonic() - start, 10)
                self.assertIn("could not publish", str(raised.exception))
        self.assertEqual(set(self.remote_files()), {"searchindex-cloud-es.js.gz"})

    def test_gives_up_at_the_deadline(self):
        source = self.write("x", "x")
        with self.assertRaises(SystemExit):
            psi.publish("file://" + os.path.join(self.root, "missing.git"), [(source, "x")], "m",
                        deadline_seconds=0, workdir=tempfile.mkdtemp(dir=self.root),
                        sleep=lambda _: None)


if __name__ == "__main__":
    unittest.main()
