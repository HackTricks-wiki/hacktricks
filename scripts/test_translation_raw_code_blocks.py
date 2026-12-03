import re
import unittest
from pathlib import Path


class SourceRawCodeBlockTests(unittest.TestCase):
    # Inline tags a raw <pre> code block may use for formatting.
    FORMATTING_TAGS = frozenset("a b br code em i kbd mark pre s samp span strong sub sup u".split())

    def test_raw_html_code_blocks_have_no_unescaped_angle_tags(self):
        """mdBook reads <name> inside a raw <pre> block as an HTML tag.

        aw2exec-__malloc_hook.md had gdb output such as "<free+25>" and
        "<list_all_lock+15>" inside <pre><code>. With mdBook 0.5.3 and
        mdbook-tabs 1.0.4 the page lost two code examples, so the rendered
        page check rejected every translation of it. Use a normal Markdown
        fence, or write the text as &lt;name&gt;.
        """
        problems = []
        for path in sorted((Path(__file__).resolve().parents[1] / "src").rglob("*.md")):
            text = path.read_text(encoding="utf-8", errors="replace")
            for block in re.finditer(r"<pre\b[^>]*>(.*?)</pre\s*>", text, re.S | re.I):
                tags = {tag for tag in re.findall(r"</?([A-Za-z][\w-]*)", block[1])
                        if tag.lower() not in self.FORMATTING_TAGS}
                if tags:
                    line = text.count("\n", 0, block.start()) + 1
                    problems.append(f"{path.name}:{line}: {sorted(tags)}")
        self.assertEqual(problems, [])


class SourceCommandFenceTests(unittest.TestCase):
    PAGE = "src/generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md"
    COMMANDS = (
        'nxc smb <ip> -u <user> -p <pass> -M reg-query -o PATH="HKLM\\\\SOFTWARE\\\\Policies\\\\Microsoft\\\\Windows\\\\WindowsUpdate" KEY="WUServer"',
        "reg query HKLM\\Software\\Policies\\Microsoft\\Windows\\WindowsUpdate",
        "arpspoof -i <iface> -t <wsus_client_ip> <wsus_server_ip>",
        "iptables -t nat -A PREROUTING -p tcp --dport 8530 -j REDIRECT --to-ports 8530",
        "iptables -t nat -L PREROUTING --line-numbers",
        "ntlmrelayx.py -t ldap://<DC> -smb2support -socks --keep-relaying --http-port 8530",
        "ntlmrelayx.py --http-port 8530 -t http://<CA>/certsrv/certfnsh.asp --adcs --no-http-server",
        "wuauclt.exe /detectnow",
    )

    def test_wsus_relay_commands_are_code_not_prose(self):
        """A command indented under a list item without a fence joins the item text.

        The translator then sends it as prose, and Main Japanese run
        47106373386 rejected the unchanged `reg query` line as copied English.
        Each command must be an exact line of a fenced code block and must not
        appear in any inline (translatable) text.
        """
        from markdown_it import MarkdownIt

        text = (Path(__file__).resolve().parents[1] / self.PAGE).read_text(encoding="utf-8")
        tokens = MarkdownIt("commonmark").parse(text)
        fenced = {line for token in tokens if token.type == "fence" for line in token.content.splitlines()}
        inline = "\n".join(token.content for token in tokens if token.type == "inline")
        for command in self.COMMANDS:
            with self.subTest(command=command):
                self.assertIn(command, fenced)
                self.assertNotIn(command, inline)


class SourceTechnicalLiteralTests(unittest.TestCase):
    ROOT = Path(__file__).resolve().parents[1]

    def code_spans(self, relative_path):
        from markdown_it import MarkdownIt

        text = (self.ROOT / relative_path).read_text(encoding="utf-8")
        return [child.content for token in MarkdownIt("commonmark").parse(text)
                if token.type == "inline" for child in (token.children or ())
                if child.type == "code_inline"]

    def test_rejected_commands_protocols_html_and_names_are_code(self):
        samples = {
            "src/binary-exploitation/basic-stack-binary-exploitation-methodology/tools/README.md": {
                "sudo gdb --core=<path/core> --quiet",
                "for i in `seq 0 20`; do ldd <executable> | grep libc; done",
            },
            "src/mobile-pentesting/android-app-pentesting/adb-commands.md": {
                "adb shell screencap <filename>",
            },
            "src/pentesting-web/file-upload/README.md": {
                "file.php#.png", "image/png", "text/plain", "application/octet-stream",
            },
            "src/pentesting-web/xss-cross-site-scripting/README.md": {
                "application/xhtml+xml", "image/svg+xml", "application/rss+xml",
            },
            "src/pentesting-web/hacking-with-cookies/README.md": {
                '<form method="GET" action="...">',
                '<form method="POST" action="...">',
                '<iframe src="..."></iframe>',
            },
            "src/windows-hardening/stealing-credentials/credentials-protections.md": {
                "Windows Server 2012", "Windows Server 2008 R2", "Windows Server 2008",
            },
            "src/pentesting-web/special-http-headers.md": {
                "X-Content-Type-Options",
            },
            "src/pentesting-web/cache-deception/cache-poisoning-via-url-discrepancies.md": {
                "7z, csv, gif, midi, png, tif, zip, avi, doc, gz, mkv, ppt, tiff, zst, avif, docx, ico, mp3, pptx, ttf, apk, dmg, iso, mp4, ps, webm, bin, ejs, jar, ogg, rar, webp, bmp, eot, jpg, otf, svg, woff, bz2, eps, jpeg, pdf, svgz, woff2, class, exe, js, pict, swf, xls, css, flac, mid, pls, tar, and xlsx",
            },
        }
        for path, expected in samples.items():
            with self.subTest(path=path):
                self.assertTrue(expected.issubset(set(self.code_spans(path))))

    def test_prose_image_alts_and_translation_sentence_remain_reader_text(self):
        from markdown_it import MarkdownIt

        samples = {
            "src/pentesting-web/xxe-xee-xml-external-entity.md":
                "Main attacks - New Entity test: Lets try to read /etc/passwd in different ways.",
            "src/mobile-pentesting/android-app-pentesting/frida-tutorial/objection-tutorial.md":
                "Hooking being easy - Hooking (watching) a method:",
        }
        for path, expected in samples.items():
            text = (self.ROOT / path).read_text(encoding="utf-8")
            images = [child.content for token in MarkdownIt("commonmark").parse(text)
                      if token.type == "inline" for child in (token.children or ())
                      if child.type == "image"]
            self.assertTrue(any(expected in alt for alt in images), path)
            self.assertNotIn(expected, self.code_spans(path), path)

        prompt_page = "src/AI/AI-Prompts.md"
        text = (self.ROOT / prompt_page).read_text(encoding="utf-8")
        self.assertIn("Strip or normalize text", text)
        self.assertNotIn("Strip or normalize text", self.code_spans(prompt_page))


if __name__ == "__main__":
    unittest.main()
