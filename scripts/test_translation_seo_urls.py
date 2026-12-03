"""Page URLs with "+" in their file name.

The CDN reads a literal "+" in a URL path as a space, so
/en/network-services-pentesting/49-pentesting-tacacs+.html returns 404 and
only .../49-pentesting-tacacs%2B.html works. The file name starts with
test_translation_ so the Main Validate job runs it.
"""
import tempfile
import unittest
from pathlib import Path

import seo_postprocess as seo

PLUS_PAGE = Path("network-services-pentesting/49-pentesting-tacacs+.html")


class PlusSignUrlTests(unittest.TestCase):
    def test_canonical_url_encodes_plus_and_keeps_other_path_characters(self):
        self.assertEqual(
            seo.canonical_url("https://hacktricks.wiki", "en", PLUS_PAGE),
            "https://hacktricks.wiki/en/network-services-pentesting/49-pentesting-tacacs%2B.html",
        )
        ordinary = Path("pentesting-web/xs-search/performance.now-+-force-heavy-task.html")
        self.assertTrue(seo.canonical_url("https://hacktricks.wiki", "es", ordinary).endswith(
            "/es/pentesting-web/xs-search/performance.now-%2B-force-heavy-task.html"))
        plain = Path("macos-hardening/macos_security/sandbox~1_(old).html")
        self.assertEqual(seo.canonical_url("https://hacktricks.wiki", "en", plain),
                         "https://hacktricks.wiki/en/macos-hardening/macos_security/sandbox~1_(old).html")

    def test_sitemap_lists_the_encoded_url(self):
        with tempfile.TemporaryDirectory() as root:
            page = Path(root) / PLUS_PAGE
            page.parent.mkdir(parents=True)
            page.write_text("<html><head><title>T</title></head><body><main><h1>T</h1></main></body></html>",
                            encoding="utf-8")
            seo.generate_language_sitemap(root, "https://hacktricks.wiki", "en", ["en", "es"], "en")
            sitemap = (Path(root) / "sitemap.xml").read_text(encoding="utf-8")
        self.assertIn("/en/network-services-pentesting/49-pentesting-tacacs%2B.html", sitemap)
        self.assertNotIn("tacacs+.html", sitemap)

    def test_same_site_links_encode_plus_but_external_links_and_queries_stay(self):
        document = (
            '<a href="../network-services-pentesting/49-pentesting-tacacs+.html#intro">TACACS+</a>'
            '<a href="https://example.com/a+b.html">external</a>'
            '<a href="/en/search.html?q=a+b">query</a>'
            '<a href="#c++">anchor</a>'
            '<a id="es" href="/en/old.html" hreflang="es">Español</a>'
        )
        updated = seo.update_language_menu_links(document, PLUS_PAGE, ["en", "es"])
        self.assertIn('href="../network-services-pentesting/49-pentesting-tacacs%2B.html#intro"', updated)
        self.assertIn('href="https://example.com/a+b.html"', updated)
        self.assertIn('href="/en/search.html?q=a+b"', updated)
        self.assertIn('href="#c++"', updated)
        self.assertIn('href="/es/network-services-pentesting/49-pentesting-tacacs%2B.html"', updated)

    def test_sidebar_files_encode_plus_links(self):
        with tempfile.TemporaryDirectory() as root:
            toc = Path(root) / "toc.js"
            toc.write_text('a.innerHTML = \'<li><a href="network-services-pentesting/49-pentesting-tacacs+.html">'
                           'TACACS+</a></li><li><a href="https://x.test/a+b">x</a></li>\';\n', encoding="utf-8")
            seo.encode_sidebar_plus_links(root)
            seo.encode_sidebar_plus_links(root)
            content = toc.read_text(encoding="utf-8")
        self.assertIn('href="network-services-pentesting/49-pentesting-tacacs%2B.html">TACACS+</a>', content)
        self.assertIn('href="https://x.test/a+b"', content)

    def test_alternate_links_in_the_seo_block_are_encoded(self):
        block = seo.build_seo_block("https://hacktricks.wiki", "en", PLUS_PAGE, ["en", "es"], "en",
                                    "TACACS+", "TACACS+ description", "HackTricks", "2026-12-03")
        self.assertIn('rel="canonical" href="https://hacktricks.wiki/en/network-services-pentesting/'
                      '49-pentesting-tacacs%2B.html"', block)
        self.assertNotIn("tacacs+.html", block)


if __name__ == "__main__":
    unittest.main()
