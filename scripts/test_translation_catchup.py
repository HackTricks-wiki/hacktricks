"""Exercise the actual workflow's Bash scope selection without model calls."""
import os
from pathlib import Path
import subprocess
import unittest


class CatchupScopeTests(unittest.TestCase):
    def run_scope(self, event, base="", head=""):
        workflow = (Path(__file__).resolve().parents[1] / ".github/workflows/translate_all.yml").read_text()
        start = workflow.index("          plan_options=(--extras")
        end = workflow.index('          if [[ ! "$TRANSLATION_REPAIR_LIMIT"', start)
        selection = workflow[start:end]
        shell = ('base_sha=resolved-base; head_sha=resolved-head\n' + selection
                 + '\nprintf "plan:%s\\n" "${plan_options[@]}"\n'
                 + 'printf "verify:%s\\n" "${verify_options[@]}"\n')
        env = dict(os.environ, GITHUB_EVENT_NAME=event, TRANSLATION_BASE_SHA=base,
                   TRANSLATION_HEAD_SHA=head, PUSH_BEFORE="push-before", PUSH_AFTER="push-after")
        return subprocess.check_output(["bash", "-eu", "-c", shell], env=env, text=True).splitlines()

    def test_push_uses_event_range(self):
        result = self.run_scope("push")
        for array in ("plan", "verify"):
            self.assertIn(f"{array}:--push-range", result)
            self.assertIn(f"{array}:push-before", result)
            self.assertIn(f"{array}:push-after", result)

    def test_dispatch_uses_resolved_requested_range_in_plan_and_verify(self):
        for base, head in (("requested-base", "requested-head"), ("requested-base", ""),
                           ("", "requested-head")):
            with self.subTest(base=base, head=head):
                result = self.run_scope("workflow_dispatch", base, head)
                for array in ("plan", "verify"):
                    self.assertIn(f"{array}:--push-range", result)
                    self.assertIn(f"{array}:resolved-base", result)
                    self.assertIn(f"{array}:resolved-head", result)
                self.assertNotIn("plan:push-before", result)

    def test_chapter_retries_do_not_fetch_whole_book_repair_history(self):
        workflow = (Path(__file__).resolve().parents[1] / ".github/workflows/translate_all.yml").read_text()
        start = workflow.index('          if [[ ! "$TRANSLATION_REPAIR_LIMIT"')
        end = workflow.index('          "${backlog[@]}" plan', start)
        selection = workflow[start:end]
        shell = ('aws() { echo "Unexpected repair-history access" >&2; exit 99; }\n'
                 + 'verify() { printf "checked:%s\\n" "$@"; }\n'
                 + 'backlog=(verify); scope=(--language it); plan_options=(); verify_options=()\n'
                 + selection + '\nprintf "continued\\n"\n')
        for reviewed in ("true", "false"):
            with self.subTest(reviewed=reviewed):
                env = dict(os.environ, RETRY_ONLY="true", PUBLISH_REVIEWED=reviewed,
                           TRANSLATION_REPAIR_LIMIT="500")
                output = subprocess.check_output(["bash", "-eu", "-c", shell], env=env, text=True)
                if reviewed == "true":
                    self.assertIn("checked:--only-requested", output)
                    self.assertNotIn("continued", output)
                else:
                    self.assertIn("continued", output)

    def test_dispatch_without_range_keeps_full_backfill_mode(self):
        result = self.run_scope("workflow_dispatch")
        self.assertNotIn("plan:--push-range", result)
        self.assertNotIn("verify:--push-range", result)


if __name__ == "__main__":
    unittest.main()
