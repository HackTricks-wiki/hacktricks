import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).with_name("upload_immutable_images.sh")
IMAGES = (
    "hacktricks-summer-discount-2026-v1.webp",
    "hacktricks-black-friday-2026-v1.webp",
    "arte-badge-v1.webp", "grte-badge-v1.webp", "azrte-badge-v1.webp",
    "krte-badge-v1.webp", "lhe-badge-v1.webp", "lee-badge-v1.webp",
    "lee-sponsor-v1.webp", "azrte-sponsor-v1.webp", "grte-sponsor-v1.webp",
    "lhe-sponsor-v1.webp", "arte-sponsor-v1.webp",
)


class ImmutableImageUploadTests(unittest.TestCase):
    def run_script(self, *, missing=None, empty=None, current=False):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            images = root / "book" / "images"
            images.mkdir(parents=True)
            for image in IMAGES:
                if image != missing:
                    (images / image).write_bytes(b"" if image == empty else b"synthetic-image")
            log = root / "aws.jsonl"
            fake = root / "aws"
            fake.write_text(
                "#!/usr/bin/env python3\n"
                "import hashlib, json, os, sys\n"
                "with open(os.environ['AWS_TEST_LOG'], 'a') as log:\n"
                "    log.write(json.dumps(sys.argv[1:]) + '\\n')\n"
                "if sys.argv[1:3] == ['s3api', 'head-object']:\n"
                "    if os.environ['AWS_TEST_CURRENT'] == '1':\n"
                "        digest = hashlib.md5(b'synthetic-image', usedforsecurity=False).hexdigest()\n"
                "        print(chr(34) + digest + chr(34), 'public,max-age=31536000,immutable', 'image/webp', sep=chr(9))\n"
                "    else:\n"
                "        sys.exit(1)\n",
                encoding="utf-8",
            )
            fake.chmod(0o755)
            env = {
                **os.environ,
                "PATH": f"{root}:{os.environ['PATH']}",
                "AWS_TEST_LOG": str(log),
                "AWS_TEST_CURRENT": str(int(current)),
            }
            result = subprocess.run(
                ["bash", str(SCRIPT), "test-bucket", "/fr/"],
                cwd=root, env=env, capture_output=True, text=True, timeout=30,
            )
            calls = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
            return result, calls

    def test_missing_last_image_fails_before_any_remote_operation(self):
        result, calls = self.run_script(missing=IMAGES[-1])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(IMAGES[-1], result.stderr)
        self.assertEqual(calls, [])

    def test_empty_last_image_fails_before_any_remote_operation(self):
        result, calls = self.run_script(empty=IMAGES[-1])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(IMAGES[-1], result.stderr)
        self.assertEqual(calls, [])

    def test_complete_set_uploads_language_and_root_copies(self):
        result, calls = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        uploads = [args for args in calls if args[:2] == ["s3", "cp"]]
        expected = [f"s3://test-bucket/{prefix}images/{image}"
                    for image in IMAGES for prefix in ("fr/", "")]
        self.assertEqual([args[3] for args in uploads], expected)
        self.assertEqual(len([args for args in calls if args[:2] == ["s3api", "head-object"]]),
                         len(expected))
        for args in uploads:
            self.assertEqual(args[args.index("--cache-control") + 1], "public,max-age=31536000,immutable")
            self.assertEqual(args[args.index("--content-type") + 1], "image/webp")

    def test_current_remote_set_is_not_uploaded(self):
        result, calls = self.run_script(current=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(calls), 2 * len(IMAGES))
        self.assertTrue(all(args[:2] == ["s3api", "head-object"] for args in calls))


if __name__ == "__main__":
    unittest.main()
