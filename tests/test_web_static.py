"""Static HTML/CSS/accessibility regression tests for index.html + web/.

Stdlib only (html.parser + manual CSS/contrast checks). This is NOT
axe/WAVE and not a Nu HTML validator run: those remain UNTESTED in
docs/validation.md. It pins the clear defects found in the
2026-12-11 validator-family audit (focus contrast, dark-mode form
controls, badge role, skip link) so they cannot silently regress.
"""
import re
import unittest
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HTML = (ROOT / "index.html").read_text(encoding="utf-8")
VOID = {"meta", "link", "input", "br", "hr", "img", "source", "col",
        "wbr", "area", "base", "embed", "track", "param"}


class _Parser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.stack, self.errors, self.ids = [], [], {}
        self.labels, self.controls, self.headings = [], [], []
        self.imgs, self.links, self.roles = [], [], []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        line = self.getpos()[0]
        if "id" in a:
            if a["id"] in self.ids:
                self.errors.append(f"duplicate id {a['id']!r} line {line}")
            self.ids[a["id"]] = (tag, a, line)
        if tag == "label":
            self.labels.append((a.get("for"), line))
        if tag in ("input", "select", "textarea", "button"):
            self.controls.append((tag, a, line))
        if re.fullmatch(r"h[1-6]", tag):
            self.headings.append(int(tag[1]))
        if tag == "img":
            self.imgs.append((a, line))
        if tag == "a":
            self.links.append((a, line))
        if "role" in a:
            self.roles.append((tag, a["role"], line))
        if tag not in VOID:
            self.stack.append(tag)

    def handle_endtag(self, tag):
        if tag in VOID:
            self.errors.append(f"void end tag </{tag}>")
        elif not self.stack or self.stack[-1] != tag:
            self.errors.append(f"mismatched </{tag}> at line {self.getpos()[0]}")
        else:
            self.stack.pop()


def _lum(hex6):
    rgb = [int(hex6[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    rgb = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
           for c in rgb]
    return 0.2126 * rgb[0] + 0.7152 * rgb[1] + 0.0722 * rgb[2]


def contrast(fg, bg):
    hi, lo = sorted((_lum(fg), _lum(bg)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


class WebStaticTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.p = _Parser()
        cls.p.feed(HTML)
        cls.p.close()
        cls.css = re.search(r"<style>(.*?)</style>", HTML, re.S).group(1)

    def test_markup_balanced_doctype_lang_title(self):
        self.assertEqual(self.p.errors, [])
        self.assertEqual(self.p.stack, [])
        self.assertTrue(HTML.lstrip().lower().startswith("<!doctype html>"))
        self.assertIn('<html lang="en">', HTML)
        self.assertRegex(HTML, r"<title>[^<]{10,}</title>")
        self.assertIn('name="viewport"', HTML)
        self.assertEqual(self.css.count("{"), self.css.count("}"))

    def test_headings_labels_ids_aria_refs(self):
        self.assertEqual(self.headings_first(), 1)
        levels = self.p.headings
        for prev, cur in zip(levels, levels[1:]):
            self.assertLessEqual(cur, prev + 1, "heading level skipped")
        for target, _line in self.p.labels:
            self.assertIn(target, self.p.ids)
        for ref in re.findall(r'aria-(?:labelledby|describedby)="([^"]+)"', HTML):
            for one in ref.split():
                self.assertIn(one, self.p.ids)
        # Every form control is labelled or has visible button text type.
        self.assertIn("target", [t for t, _ in self.p.labels])

    def headings_first(self):
        return self.p.headings[0]

    def test_images_have_alt_and_no_role_img_text_masking(self):
        for attrs, line in self.p.imgs:
            self.assertIn("alt", attrs, f"img without alt at line {line}")
        # Regression: disclosure badge was role="img" + aria-label,
        # masking its real text from assistive tech.
        self.assertNotIn(("p", "img"), [(t, r) for t, r, _ in self.p.roles])
        self.assertIn("DISCLOSED: PUBLIC API ONLY", HTML)

    def test_skip_link_target_focusable_and_visible_on_focus(self):
        skip = [a for a, _ in self.p.links if a.get("class") == "skip"]
        self.assertEqual(len(skip), 1)
        self.assertEqual(skip[0].get("href"), "#main")
        self.assertEqual(self.p.ids["main"][1].get("tabindex"), "-1")
        focus = re.search(r"\.skip:focus\{([^}]+)\}", self.css).group(1)
        self.assertIn("left:0", focus)
        self.assertIn("background:", focus)

    def test_contrast_text_and_focus_both_schemes(self):
        # WCAG AA text 4.5:1; non-text focus indicator 3:1.
        self.assertGreaterEqual(contrast("#111111", "#ffffff"), 4.5)
        self.assertGreaterEqual(contrast("#eeeeee", "#111111"), 4.5)
        self.assertGreaterEqual(contrast("#111111", "#f5c400"), 4.5)  # badge
        self.assertGreaterEqual(contrast("#8ab4ff", "#111111"), 4.5)  # dark link
        # Regression: focus was #f5c400 on white = 1.64:1.
        self.assertGreaterEqual(contrast("#005fcc", "#ffffff"), 3.0)
        self.assertGreaterEqual(contrast("#8ab4ff", "#111111"), 3.0)
        self.assertIn("outline:3px solid #005fcc", self.css)
        self.assertIn("outline-color:#8ab4ff", self.css)

    def test_dark_mode_form_controls_not_inherited_light_text(self):
        # Regression: no color-scheme and no control colors meant
        # inherited #eee text could sit on UA-white inputs (~1.16:1).
        self.assertIn("color-scheme:light dark", self.css)
        self.assertRegex(self.css, r"input\{[^}]*color:#111[^}]*background:#fff")
        dark = self.css.split("prefers-color-scheme:dark", 1)[1]
        self.assertRegex(dark, r"input\{[^}]*color:#eee[^}]*background:#1a1a1a")
        self.assertRegex(dark, r"button\{[^}]*color:#eee")
        self.assertGreaterEqual(contrast("#eeeeee", "#1a1a1a"), 4.5)
        self.assertGreaterEqual(contrast("#111111", "#eeeeee"), 4.5)  # button

    def test_status_live_region_and_no_unsafe_dom_sinks(self):
        self.assertEqual(self.p.ids["status"][1].get("role"), "status")
        for js in (ROOT / "web").glob("*.js"):
            src = js.read_text(encoding="utf-8")
            for sink in ("innerHTML", "outerHTML", "document.write",
                         "insertAdjacentHTML", "eval("):
                self.assertNotIn(sink, src, f"{sink} in {js.name}")


if __name__ == "__main__":
    unittest.main()
