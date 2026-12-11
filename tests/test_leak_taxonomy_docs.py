"""Pin leak-taxonomy doc structure and analyzer bounds.

Docs are a safety surface here: if the attribution levels or the
no-fingerprinting / no-active-probing bounds silently drop out of the
docs, that is policy drift. These tests fail loudly instead.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
DOC = (ROOT / "docs" / "leak-taxonomy.md").read_text(encoding="utf-8")
LOW = DOC.lower()


class LeakTaxonomyDocTests(unittest.TestCase):
    def test_three_situations_present(self):
        for term in ("hacking / probing", "visiting", "listening"):
            self.assertIn(term, LOW)

    def test_five_categories_present(self):
        for term in ("temporal", "implementation", "infrastructure",
                     "behavioral", "accidental disclosure"):
            self.assertIn(term, LOW)

    def test_attribution_levels_never_collapsed(self):
        for level in ("connection", "device / client implementation",
                      "network provider", "infrastructure relationship",
                      "operator", "person responsible"):
            self.assertIn(level, LOW)
        self.assertIn("never collapse", LOW)
        self.assertIn("an ip address is not a person", LOW)

    def test_cross_layer_observed_vs_inferred(self):
        self.assertIn("cross-layer correlation", LOW)
        self.assertIn("observed", LOW)
        self.assertIn("inferred", LOW)
        self.assertIn("independent", LOW)
        self.assertIn("falsifier", LOW)

    def test_analyzer_bounds_stated(self):
        self.assertIn("request-side signals only", LOW)
        self.assertIn("no fingerprinting visitors beyond disclosed", LOW)
        self.assertIn("no active probing", LOW)
        self.assertIn("verdict: null", LOW)

    def test_cross_references(self):
        self.assertIn("strata-agents", LOW)
        threat = (ROOT / "docs" / "threat-model.md").read_text(encoding="utf-8")
        self.assertIn("leak-taxonomy.md", threat)
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("docs/leak-taxonomy.md", readme)


class NoFingerprintingSurfaceTests(unittest.TestCase):
    """The web UI must not quietly grow a fingerprinting surface."""

    def test_no_fingerprint_apis_in_web_or_src(self):
        banned = ("canvas", "webgl", "audiocontext", "navigator.plugins",
                  "navigator.useragent", "screen.width", "gettimezoneoffset")
        for base in (ROOT / "web", ROOT / "src"):
            for path in base.rglob("*"):
                if path.suffix not in (".js", ".py", ".html"):
                    continue
                text = path.read_text(encoding="utf-8", errors="ignore").lower()
                for term in banned:
                    self.assertNotIn(
                        term, text,
                        f"{term} found in {path.relative_to(ROOT)}: "
                        "fingerprinting surface contradicts leak-taxonomy bounds")

    def test_web_fetch_fixed_host_only(self):
        for path in (ROOT / "web").rglob("*.js"):
            text = path.read_text(encoding="utf-8")
            for line in text.splitlines():
                if "fetch(" in line:
                    self.assertIn("api.github.com", line,
                                  f"non-fixed-host fetch in {path.name}: {line.strip()}")


if __name__ == "__main__":
    unittest.main()
