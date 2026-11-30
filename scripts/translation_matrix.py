"""Choose the Translate All job matrix for translations and reviewed releases."""

import argparse
import json
from html.parser import HTMLParser
from pathlib import Path


TRANSLATION_LOCALES = {"pt": "Brazilian Portuguese", "zh": "Simplified Chinese"}


LANGUAGES = (
    ("Afrikaans", "af"),
    ("German", "de"),
    ("Greek", "el"),
    ("Spanish", "es"),
    ("French", "fr"),
    ("Hindi", "hi"),
    ("Italian", "it"),
    ("Japanese", "ja"),
    ("Korean", "ko"),
    ("Polish", "pl"),
    ("Portuguese", "pt"),
    ("Serbian", "sr"),
    ("Swahili", "sw"),
    ("Turkish", "tr"),
    ("Ukrainian", "uk"),
    ("Vietnamese", "vi"),
    ("Chinese", "zh"),
)


MENU_LABELS = {
    "af": "Afrikaans", "de": "Deutsch", "el": "Ελληνικά", "en": "English",
    "es": "Español", "fr": "Français", "hi": "हिन्दी", "it": "Italiano",
    "ja": "日本語", "ko": "한국어", "pl": "Polski", "pt": "Português (Brasil)",
    "sr": "Српски", "sw": "Kiswahili", "tr": "Türkçe", "uk": "Українська",
    "vi": "Tiếng Việt", "zh": "简体中文",
}
MENU_LANGUAGE_TAGS = {"pt": "pt-BR", "zh": "zh-Hans"}


class LanguageMenu(HTMLParser):
    def __init__(self):
        super().__init__()
        self.options = []
        self.option = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "a" and attrs.get("role") == "menuitem" and "hreflang" in attrs:
            self.option = (attrs, [])

    def handle_data(self, data):
        if self.option is not None:
            self.option[1].append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self.option is not None:
            self.options.append(self.option)
            self.option = None


def check_menu(html):
    menu = LanguageMenu()
    menu.feed(html)
    menu.close()
    expected_codes = {"en", *(code for _, code in LANGUAGES)}
    if MENU_LABELS.keys() != expected_codes:
        raise ValueError("Update the native menu labels to match the translation matrix")
    codes = [attrs.get("id") for attrs, _ in menu.options]
    if len(codes) != len(expected_codes) or set(codes) != expected_codes:
        raise ValueError("The language menu must contain each configured locale exactly once")
    for attrs, parts in menu.options:
        code = attrs["id"]
        tag = MENU_LANGUAGE_TAGS.get(code, code)
        label = "".join(parts).strip()
        # Flags may precede the text. They are Unicode regional indicators.
        label = label.lstrip("".join(chr(point) for point in range(0x1F1E6, 0x1F200))).strip()
        if label != MENU_LABELS[code]:
            raise ValueError(f"The language menu is missing the native label for {code}")
        if (attrs.get("href"), attrs.get("lang"), attrs.get("hreflang")) != (f"/{code}/", tag, tag):
            raise ValueError(f"The language menu has a mismatched destination or language tag for {code}")


REVIEWED_EDITION_LIMIT = 20
REVIEWED_BATCH_SIZES = (REVIEWED_EDITION_LIMIT, 30)


def reviewed_chapter_paths(value, *, batch_size=REVIEWED_EDITION_LIMIT):
    """Parse an exact language-to-paths mapping for a reviewed release."""
    if batch_size not in REVIEWED_BATCH_SIZES:
        raise ValueError(f"Unsupported reviewed batch size: {batch_size}")

    def unique_keys(entries):
        mapping = dict(entries)
        if len(entries) != len(mapping):
            raise ValueError("Duplicate languages in the reviewed editions mapping")
        return mapping

    try:
        requested = json.loads(value, object_pairs_hook=unique_keys)
    except json.JSONDecodeError as error:
        raise ValueError("Reviewed editions must be a JSON object mapping languages to chapter lists") from error
    if not isinstance(requested, dict) or not requested:
        raise ValueError("Reviewed editions must specify at least one language and chapter")
    if requested.keys() - {code for _, code in LANGUAGES}:
        raise ValueError("Unknown language in the reviewed editions mapping")

    chapters = {}
    for code, paths in requested.items():
        if not isinstance(paths, list) or not paths:
            raise ValueError(f"{code}: supply a nonempty list of chapter paths")
        for path in paths:
            if (not isinstance(path, str) or not path.startswith("src/") or not path.endswith(".md")
                    or path != path.strip() or path == "src/SUMMARY.md" or "," in path
                    or any(part in {"", ".", ".."} for part in path.split("/"))
                    or any(not char.isprintable() for char in path)):
                raise ValueError(f"{code}: reviewed editions must name Markdown chapters under src/")
        chapters[code] = sorted(set(paths))
    if sum(map(len, chapters.values())) > batch_size:
        raise ValueError(f"A reviewed release can include at most {batch_size} chapter editions")
    return chapters


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--only", default="", help="Limit the matrix to comma-separated language branches")
    action.add_argument("--reviewed-editions", help="Map each reviewed language to its own JSON array of chapters")
    action.add_argument("--check-menu", type=Path, help="Verify the theme's native-language menu")
    parser.add_argument("--reviewed-batch-size", type=int, choices=REVIEWED_BATCH_SIZES,
                        default=REVIEWED_EDITION_LIMIT, help="Maximum editions in a reviewed release")
    args = parser.parse_args()
    if args.check_menu:
        try:
            check_menu(args.check_menu.read_text(encoding="utf-8"))
        except ValueError as exc:
            parser.error(str(exc))
        return
    chapters = {}
    if args.reviewed_editions is not None:
        try:
            chapters = reviewed_chapter_paths(args.reviewed_editions, batch_size=args.reviewed_batch_size)
        except ValueError as exc:
            parser.error(str(exc))
        requested = chapters.keys()
    else:
        requested = {code.strip() for code in args.only.split(",")} if args.only else set()
        if requested - {code for _, code in LANGUAGES}:
            parser.error(f"unknown language branch in: {args.only}")
    matrix = []
    for name, code in LANGUAGES:
        if requested and code not in requested:
            continue
        job = {"name": name, "language": TRANSLATION_LOCALES.get(code, name), "branch": code}
        if code in chapters:
            job["files"] = ",".join(chapters[code])
        matrix.append(job)
    print("matrix=" + json.dumps({"include": matrix}, separators=(",", ":")))


if __name__ == "__main__":
    main()
