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


if __name__ == "__main__":
    unittest.main()
