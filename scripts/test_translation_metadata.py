"""Check generated language metadata and localized book navigation."""

from argparse import Namespace
import html
import json
from pathlib import Path
import re
import tempfile
import unittest
from xml.etree import ElementTree

from seo_postprocess import (
    DEFAULT_LANGUAGES, LOCALIZED_SITE_DESCRIPTIONS, MACF_CHAPTER, REFERENCE_HEADING, REFERENCE_LABELS,
    SITE_DESCRIPTIONS, generate_language_sitemap, localize_reference_heading, process_pages, update_document,
)


class TranslationMetadataTests(unittest.TestCase):
    languages = ["en", "pt", "zh"]
    site = "https://example.org"

    def test_locale_metadata_and_menu_links_keep_the_branch_urls(self):
        theme = Path("theme/index.hbs").read_text(encoding="utf-8")
        page = Path("guide/getting-started.html")
        for branch, tag, og_tag in (("pt", "pt-BR", "pt_BR"), ("zh", "zh-Hans", "zh_CN")):
            with self.subTest(branch=branch):
                html = update_document(
                    theme.replace("{{ language }}", branch),
                    self.site, branch, page, self.languages, "en", "Book", "2025-01-01",
                )
                self.assertIn(f'<html lang="{tag}"', html)
                self.assertIn(f'<meta property="og:locale" content="{og_tag}">', html)
                self.assertIn(f'hreflang="{tag}" href="{self.site}/{branch}/{page}"', html)
                self.assertIn(f'id="{branch}" href="/{branch}/{page}" hreflang="{tag}"', html)
                structured = re.search(r'<script type="application/ld\+json">(.*?)</script>', html)[1]
                records = json.loads(structured)
                self.assertTrue(any(item.get("inLanguage") == tag for item in records))
                companion_links = re.findall(r'<a data-companion-book href="([^"]+)"', html)
                self.assertEqual(len(companion_links), 2)
                self.assertTrue(all(link.endswith(f"/{branch}/") for link in companion_links))

    def test_homepage_metadata_has_one_localized_description_per_language(self):
        site_name = "HackTricks"
        self.assertEqual(set(LOCALIZED_SITE_DESCRIPTIONS), set(DEFAULT_LANGUAGES) - {"en"})
        self.assertEqual(len(set(LOCALIZED_SITE_DESCRIPTIONS.values())), len(DEFAULT_LANGUAGES) - 1)
        source = '<html lang="pt"><head><title>Guide</title><meta name="description" content="old"></head></html>'
        expected = {"en": SITE_DESCRIPTIONS[site_name], **LOCALIZED_SITE_DESCRIPTIONS}
        for language, description in expected.items():
            with self.subTest(language=language):
                rendered = update_document(
                    source.replace('lang="pt"', f'lang="{language}"'),
                    self.site, language, Path("index.html"), DEFAULT_LANGUAGES, "en", site_name, "2025-01-01",
                )
                for selector in ('name="description"', 'property="og:description"', 'name="twitter:description"'):
                    self.assertIn(f'<meta {selector} content="{html.escape(description, quote=True)}">', rendered)
                structured = re.search(r'<script type="application/ld\+json">(.*?)</script>', rendered)[1]
                records = json.loads(structured)
                self.assertEqual(
                    {record["@type"]: record["description"] for record in records if "description" in record},
                    {kind: description for kind in ("Organization", "WebSite", "WebPage")},
                )

    def test_rendered_reference_headings_use_the_same_labels_as_the_browser_fallback(self):
        theme = Path("theme/book.js").read_text(encoding="utf-8")
        block = re.search(r"const referenceLabels = \{(.*?)\};", theme, re.S)[1]
        self.assertEqual(dict(re.findall(r'(\w+): "([^"]+)"', block)), REFERENCE_LABELS)
        self.assertEqual(set(REFERENCE_LABELS), set(DEFAULT_LANGUAGES))
        example = html.escape(REFERENCE_HEADING)
        citation = '<sup><a href="#references">[1]</a></sup>'
        source = REFERENCE_HEADING + f'<main>{citation}{REFERENCE_HEADING}<pre>{example}</pre></main>'
        for language, label in REFERENCE_LABELS.items():
            with self.subTest(language=language):
                updated = localize_reference_heading(source, language)
                localized = REFERENCE_HEADING.replace(">References<", f">{label}<")
                self.assertEqual(updated, REFERENCE_HEADING + f'<main>{citation}{localized}<pre>{example}</pre></main>')
                self.assertEqual(localize_reference_heading(updated, language), updated)

    def test_macf_readme_links_use_published_chapter_routes(self):
        sandbox = '<a href="macos-sandbox/README.html">Sandbox</a>'
        tcc = '<a href="macos-tcc/README.html#architecture">TCC</a>'
        example = html.escape(sandbox)
        source = f'<html><head><title>Security</title></head><main>{sandbox}{tcc}<pre>{example}</pre></main></html>'

        def render(page):
            return update_document(source, self.site, "pt", page, self.languages, "en", "Book", "2025-01-01")

        corrected = render(MACF_CHAPTER)
        self.assertIn('href="macos-sandbox/index.html"', corrected)
        self.assertIn('href="macos-tcc/index.html#architecture"', corrected)
        self.assertIn(example, corrected)
        self.assertIn(sandbox, render(Path("other.html")))

    def test_chapter_only_metadata_keeps_other_artifacts_unchanged(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            book = root / "book"
            book.mkdir()
            markup = (
                '<html lang="pt"><head><title>Reference Guide - Book</title></head><body><main>'
                '<h1><span class="translation-source-anchor" id="reference-guide"></span>Guia de referência</h1>'
                '<p>Conteúdo</p></main></body></html>'
            )
            chapter = book / "Guia de referência.html"
            unrelated = book / "unrelated.html"
            sitemap = book / "sitemap.xml"
            for file in (chapter, unrelated):
                file.write_text(markup, encoding="utf-8")
            sitemap.write_text("Existing sitemap", encoding="utf-8")
            manifest = root / "chapters.txt"
            args = Namespace(book_dir=book, html_list=manifest, languages="en,pt",
                             site_url=self.site, lang="pt", default_lang="en", site_name="Book")

            manifest.write_text(f"{chapter.name}\n../escape.html\n", encoding="utf-8")
            with self.assertRaisesRegex(SystemExit, "Invalid rendered HTML chapter"):
                process_pages(args)
            self.assertEqual(chapter.read_text(encoding="utf-8"), markup)

            manifest.write_text(f"{chapter.name}\n", encoding="utf-8")
            process_pages(args)
            rendered = chapter.read_text(encoding="utf-8")
            self.assertIn('<html lang="pt-BR"', rendered)
            self.assertIn('<title>Guia de referência - Book</title>', rendered)
            self.assertIn('<meta property="og:title" content="Guia de referência - Book">', rendered)
            self.assertNotIn("Reference Guide - Book", rendered)
            self.assertEqual(unrelated.read_text(encoding="utf-8"), markup)
            self.assertEqual(sitemap.read_text(encoding="utf-8"), "Existing sitemap")

            homepage = book / "index.html"
            homepage.write_text(markup, encoding="utf-8")
            args.html_list = None
            process_pages(args)
            full_build = unrelated.read_text(encoding="utf-8")
            for tag in (
                '<title>Guia de referência - Book</title>',
                '<meta property="og:title" content="Guia de referência - Book">',
                '<meta name="twitter:title" content="Guia de referência - Book">',
            ):
                self.assertIn(tag, full_build)
            self.assertIn('<title>Reference Guide - Book</title>', homepage.read_text(encoding="utf-8"))

    def test_sitemap_uses_the_same_locale_tags_and_urls(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "guide.html").write_text("<html></html>", encoding="utf-8")
            generate_language_sitemap(root, self.site, "pt", self.languages, "en")
            tree = ElementTree.parse(root / "sitemap.xml")
            links = tree.findall(".//{http://www.w3.org/1999/xhtml}link")
        self.assertEqual(
            {link.get("hreflang"): link.get("href") for link in links},
            {
                "en": f"{self.site}/en/guide.html",
                "pt-BR": f"{self.site}/pt/guide.html",
                "zh-Hans": f"{self.site}/zh/guide.html",
                "x-default": f"{self.site}/en/guide.html",
            },
        )


if __name__ == "__main__":
    unittest.main()
