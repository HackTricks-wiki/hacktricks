"""Verify that mdBook renders the localized missing-page copy."""

from html.parser import HTMLParser
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from render_localized_error import (
    ERROR_TEXT, localize_rendered_error_page, localized_error_markdown, render_error_assets,
)
from translation_matrix import LANGUAGES, MENU_LABELS, MENU_LANGUAGE_TAGS


class ErrorLinks(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = {}

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "a" and "hreflang" in attrs:
            self.links[attrs["hreflang"]] = attrs.get("href")


class ErrorPageTests(unittest.TestCase):
    def test_every_edition_has_translated_copy_and_a_home_link(self):
        locales = {"en", *(code for _, code in LANGUAGES)}
        self.assertEqual(locales, set(ERROR_TEXT))
        for branch, (heading, description, label) in ERROR_TEXT.items():
            with self.subTest(branch=branch):
                page = localized_error_markdown(branch)
                self.assertIn(f"# {heading}\n", page)
                self.assertIn(description, page)
                self.assertIn(f"[{label}](/{branch}/)", page)
                if branch != "en":
                    self.assertNotIn(ERROR_TEXT["en"][0], page)

    def run_cli(self, root, *args):
        script = Path(__file__).with_name("render_localized_error.py").resolve()
        return subprocess.run(
            [sys.executable, str(script), *args], cwd=root, capture_output=True, text=True,
        )

    def test_cli_generates_markdown_and_localizes_rendered_html(self):
        # Exercise the actual CLI invocations used by the build workflows,
        # without requiring mdBook or copying the theme assets.
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "src").mkdir()
            (root / "book").mkdir()
            result = self.run_cli(root, "--language", "fr")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((root / "src/404.md").read_text(encoding="utf-8"),
                             localized_error_markdown("fr"))
            page = root / "book/404.html"
            page.write_text('<html lang="en"><head><title>Page not found - Guide</title></head></html>',
                            encoding="utf-8")
            result = self.run_cli(root, "--language", "fr", "--rendered")
            self.assertEqual(result.returncode, 0, result.stderr)
            text = page.read_text(encoding="utf-8")
            self.assertIn('<html lang="fr">', text)
            self.assertIn('<title>Page introuvable - Guide</title>', text)

    def test_cli_rejects_rendered_without_a_language(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for args in (("--rendered",), ("--publish-dir", str(root / "release"), "--rendered")):
                with self.subTest(args=args):
                    result = self.run_cli(root, *args)
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertNotIn("Traceback", result.stderr)
            self.assertFalse((root / "release").exists())

    @unittest.skipUnless(shutil.which("mdbook"), "mdBook is required to verify the error-page release files")
    def test_error_only_release_contains_only_the_expected_html_files(self):
        with tempfile.TemporaryDirectory() as folder:
            destination = Path(folder)
            render_error_assets(destination)
            files = {path.relative_to(destination).as_posix() for path in destination.rglob("*") if path.is_file()}
            self.assertEqual(files, {"404.html", *(f"{branch}/404.html" for branch in ERROR_TEXT)})
            self.assertEqual((destination / "404.html").read_bytes(), (destination / "en/404.html").read_bytes())
            for branch, (heading, description, return_label) in ERROR_TEXT.items():
                with self.subTest(branch=branch):
                    page = (destination / branch / "404.html").read_text(encoding="utf-8")
                    self.assertIn(f'<base href="/{branch}/">', page)
                    self.assertIn(f"<title>{heading} - ", page)
                    self.assertIn(f"<p>{description}</p>", page)
                    self.assertIn(f'<a href="/{branch}/">{return_label}</a>', page)
                    self.assertIn('name="robots" content="noindex, follow"', page)

    @unittest.skipUnless(shutil.which("mdbook"), "mdBook is required to verify the rendered error page")
    def test_mdbook_renders_fallback_language_links_and_localized_content(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / "src"
            source.mkdir()
            (source / "SUMMARY.md").write_text("# Summary\n\n- [Guide](guide.md)\n", encoding="utf-8")
            (source / "guide.md").write_text("# Guide\n", encoding="utf-8")
            for locale in ("en", "pt", "ja"):
                with self.subTest(locale=locale):
                    (root / "book.toml").write_text(f'[book]\ntitle = "Guide"\nlanguage = "{locale}"\n')
                    (source / "404.md").write_text(localized_error_markdown(locale), encoding="utf-8")
                    subprocess.run(["mdbook", "build", str(root)], check=True, capture_output=True)
                    page = localize_rendered_error_page((root / "book/404.html").read_text(encoding="utf-8"), locale)
                    heading, description, return_label = ERROR_TEXT[locale]
                    self.assertIn(f'<html lang="{MENU_LANGUAGE_TAGS.get(locale, locale)}"', page)
                    self.assertIn(f"<title>{heading} - Guide</title>", page)
                    self.assertIn(f">{heading}</a></h1>", page)
                    self.assertIn(f"<p>{description}</p>", page)
                    self.assertIn(f'<a href="/{locale}/">{return_label}</a>', page)
                    if locale == "en":
                        parser = ErrorLinks()
                        parser.feed(page)
                        self.assertEqual(parser.links, {
                            MENU_LANGUAGE_TAGS.get(branch, branch): f"/{branch}/"
                            for branch in MENU_LABELS
                        })


if __name__ == "__main__":
    unittest.main()
