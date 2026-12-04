import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("cloudfront_invalidate.sh")


class CloudFrontInvalidateTests(unittest.TestCase):
    def run_script(self, *paths, failures=0):
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            calls = directory / "calls"
            state = directory / "failures"
            state.write_text(str(failures))
            fake = directory / "aws"
            fake.write_text(
                "#!/usr/bin/env bash\n"
                f'printf "%s\\n" "$*" >> "{calls}"\n'
                f'left=$(cat "{state}")\n'
                'if ((left > 0)); then\n'
                f'  echo $((left - 1)) > "{state}"\n'
                '  echo "An error occurred (TooManyInvalidationsInProgress)" >&2\n'
                "  exit 254\n"
                "fi\n"
                "echo I123\n"
            )
            fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
            sleeper = directory / "sleep"
            sleeper.write_text("#!/usr/bin/env bash\nexit 0\n")
            sleeper.chmod(sleeper.stat().st_mode | stat.S_IEXEC)
            env = {**os.environ, "PATH": f"{directory}:{os.environ['PATH']}"}
            result = subprocess.run(
                ["bash", str(SCRIPT), "E123", *paths], env=env, capture_output=True, text=True,
            )
            sent = calls.read_text().splitlines() if calls.exists() else []
            return result, sent

    @staticmethod
    def paths_of(call):
        return call.split("--paths ", 1)[1].split(" --query", 1)[0].split()

    def test_several_pages_of_one_edition_become_one_wildcard(self):
        result, calls = self.run_script("/es/a.html", "/es/b/index.html", "/es/b/")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.paths_of(calls[0]), ["/es/*"])

    def test_a_single_page_keeps_its_exact_path(self):
        _, calls = self.run_script("/es/a.html")
        self.assertEqual(self.paths_of(calls[0]), ["/es/a.html"])

    def test_root_files_and_other_editions_are_kept_apart(self):
        _, calls = self.run_script("/en/*", "/robots.txt", "/sitemap.xml", "/fr/404.html", "/robots.txt")
        self.assertEqual(self.paths_of(calls[0]), ["/robots.txt", "/sitemap.xml", "/en/*", "/fr/404.html"])

    def test_no_paths_creates_no_invalidation(self):
        result, calls = self.run_script()
        self.assertEqual(result.returncode, 0)
        self.assertEqual(calls, [])

    def test_wildcard_limit_is_retried(self):
        result, calls = self.run_script("/es/a.html", "/es/b.html", failures=2)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(calls), 3)

    def test_other_errors_fail_immediately(self):
        with tempfile.TemporaryDirectory() as directory:
            fake = Path(directory) / "aws"
            fake.write_text("#!/usr/bin/env bash\necho AccessDenied >&2\nexit 254\n")
            fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
            env = {**os.environ, "PATH": f"{directory}:{os.environ['PATH']}"}
            result = subprocess.run(["bash", str(SCRIPT), "E123", "/es/a.html"], env=env,
                                    capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main()
