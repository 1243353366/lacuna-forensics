import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))
from lacuna import metadata_game as g
class T(unittest.TestCase):
    def test_forgery_verify(self):
        self.assertFalse(g.verify_claim("fbmd", True)["authenticity_verified"])
        self.assertFalse(g.verify_claim("c2pa", True)["authenticity_verified"])
        self.assertFalse(g.verify_claim("c2pa", True, True, True)["validation_passed"])
        self.assertTrue(g.verify_claim("c2pa", True, True, True, True)["validation_passed"])
        self.assertFalse(g.verify_claim("c2pa", True, True, True, True)["authenticity_verified"])
        self.assertIsNone(g.verify_claim("pixel_watermark", False)["verdict"])
    def test_contradictions_opposite_breadcrumbs(self):
        r = g.contradictions([
          {"id": "ok", "claim": {"date": "2026"}, "observed": {"date": "2026"}},
          {"id": "bad", "claim": {"date": "2026", "ai": False},
           "observed": {"date": "2024", "ai": True}}])
        self.assertTrue(r[0]["happy_path"]); self.assertFalse(r[1]["happy_path"])
        self.assertEqual(set(r[1]["contradictions"]), {"date", "ai"})
    def test_game_html_harmless(self):
        h = g.render_html()
        self.assertIn("screenshot this page", h)
        self.assertNotIn("http://", h); self.assertNotIn("https://", h)
        s = g.simulate(); self.assertTrue(s["harmless"]); self.assertIsNone(s["verdict"])
        self.assertIn("screenshot", g.FRAGILITY)
if __name__ == "__main__": unittest.main()
class Regressions(unittest.TestCase):
    def test_missing_not_happy_and_simulate(self):
        r=g.contradictions([{"id":"x","claim":{"date":"2026"},"observed":{}}])
        self.assertFalse(r[0]["happy_path"])
        self.assertEqual(g.simulate([])["log"],[])
        with self.assertRaises(ValueError): g.simulate("crop")
        with self.assertRaises(ValueError): g.simulate(["nope"])
    def test_c2pa_marker_container_only(self):
        self.assertEqual(g.detect_c2pa_markers(b"\xff\xd8\xff\xdaJPcaBX")["markers"],[])
        import zlib as _z
        def ch(t,d=b""): return len(d).to_bytes(4,"big")+t+d+(_z.crc32(t+d)&0xffffffff).to_bytes(4,"big")
        png=b"\x89PNG\r\n\x1a\n"+ch(b"IHDR",bytes(13))+ch(b"caBX")+ch(b"IEND")
        self.assertIn("png_cabx_candidate",g.detect_c2pa_markers(png)["markers"])
