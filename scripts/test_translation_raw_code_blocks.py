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


if __name__ == "__main__":
    unittest.main()
