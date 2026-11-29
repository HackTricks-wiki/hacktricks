"""Verify that mdBook renders the localized missing-page copy."""

from html.parser import HTMLParser
import json
from pathlib import Path
import re
import shutil
import subprocess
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

    @unittest.skipUnless(shutil.which("node"), "Node.js is required to verify fallback localization")
    def test_english_fallback_uses_the_locale_from_the_missing_url(self):
        page = localize_rendered_error_page('<html lang="en"><main></main></html>', "en")
        script = re.search(r'<script id="localized-error-fallback">(.*?)</script>', page, re.S)[1]
        runner = """
            const vm = require("node:vm");
            const { script, locales } = JSON.parse(require("node:fs").readFileSync(0, "utf8"));
            const results = {};
            for (const locale of locales) {
                const heading = {textContent: "Page not found"};
                const description = {textContent: "This page may have moved or been removed."};
                const home = {textContent: "Return to the book", href: "/en/"};
                const languages = {hidden: false};
                const tags = {
                    "h1#page-not-found a.header": heading,
                    "h1#page-not-found + p": description,
                    'a[href="/en/"]:not([hreflang])': home,
                };
                const document = {
                    title: "Page not found - Guide",
                    documentElement: {lang: "en"},
                    querySelector: () => ({
                        querySelector: selector => tags[selector],
                        querySelectorAll: () => [languages],
                    }),
                };
                vm.runInNewContext(script, {document, location: {pathname: `/${locale}/missing.html`}});
                results[locale] = [
                    document.documentElement.lang, document.title, heading.textContent,
                    description.textContent, home.textContent, home.href, languages.hidden,
                ];
            }
            console.log(JSON.stringify(results));
        """
        result = subprocess.run(
            ["node", "-e", runner], input=json.dumps({"script": script, "locales": [*ERROR_TEXT, "unknown"]}),
            text=True, capture_output=True, check=True,
        )
        rendered = json.loads(result.stdout)
        for locale, strings in ERROR_TEXT.items():
            self.assertEqual(rendered[locale], [
                MENU_LANGUAGE_TAGS.get(locale, locale), f"{strings[0]} - Guide", *strings,
                f"/{locale}/", locale != "en",
            ])
        self.assertEqual(rendered["unknown"], rendered["en"])
        self.assertEqual(localize_rendered_error_page(page, "en"), page)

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
