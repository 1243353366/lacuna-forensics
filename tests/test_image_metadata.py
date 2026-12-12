import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))
from lacuna import image_metadata as m
class stella_pixel:
 @staticmethod
 def write_png(w,h,rgb):
  import struct,zlib
  def ch(t,d): return struct.pack(">I",len(d))+t+d+struct.pack(">I",zlib.crc32(t+d)&0xffffffff)
  raw=b"".join(b"\x00"+rgb[y*w*3:(y+1)*w*3] for y in range(h))
  return b"\x89PNG\r\n\x1a\n"+ch(b"IHDR",struct.pack(">IIBBBBB",w,h,8,2,0,0,0))+ch(b"IDAT",zlib.compress(raw))+ch(b"IEND",b"")

def iptc(rec, ds, val):
    return b"\x1c" + bytes([rec, ds]) + struct.pack(">H", len(val)) + val

def jpeg_with_fbmd():
    data = iptc(2, 40, b"FBMD" + b"a1b2c3d4" * 4) + iptc(2, 55, b"20261212")
    irb = b"8BIM" + struct.pack(">H", 0x0404) + b"\x00\x00" + \
        struct.pack(">I", len(data)) + data + (b"\x00" if len(data) % 2 else b"")
    body = b"Photoshop 3.0\x00" + irb
    app13 = b"\xff\xed" + struct.pack(">H", len(body) + 2) + body
    return b"\xff\xd8" + app13 + b"\xff\xd9"

class T(unittest.TestCase):
    def test_detect_redacted_and_strip_preserves_other_iptc(self):
        jpg = jpeg_with_fbmd()
        det = m.detect_fbmd(jpg)
        self.assertEqual(det["count"], 1)
        self.assertIsNone(det["fbmd"][0]["value"])
        self.assertNotIn("a1b2c3d4", str(det))
        clean, rep = m.strip_fbmd_jpeg(jpg)
        self.assertEqual(rep["removed"], 1)
        self.assertEqual(m.detect_fbmd(clean)["count"], 0)
        self.assertIn(b"20261212", clean)  # other IPTC preserved
    def test_weird_metadata_own_image_no_fbmd_forge(self):
        clean,_=m.strip_fbmd_jpeg(jpeg_with_fbmd()); jpg = m.add_weird_metadata(clean)
        self.assertIn(b"WEIRD-CANARY", jpg)
        with self.assertRaises(ValueError):
            m.add_weird_metadata(jpg, "Content Seal verified")
        png = stella_pixel.write_png(4, 4, bytes(48))
        png2 = m.add_weird_metadata(png)
        self.assertIn(b"WeirdCanary", png2)
        stripped, rep = m.strip_png_text(png2)
        self.assertEqual(rep["removed"], 1)
        self.assertNotIn(b"WeirdCanary", stripped)
    def test_bounds(self):
        with self.assertRaises(ValueError): m.detect_fbmd(b"nope")
        with self.assertRaises(ValueError): m.strip_fbmd_jpeg(b"\xff\xd8\xff\xed\xff\xff")
if __name__ == "__main__": unittest.main()
class Regressions(unittest.TestCase):
    def test_multi_iptc_unknown_trailing(self):
        def res(uid,data,sig=b"8BIM"):
            return sig+struct.pack(">H",uid)+b"\x00\x00"+struct.pack(">I",len(data))+data+(b"\x00" if len(data)%2 else b"")
        d1=iptc(2,40,b"FBMD"+b"a1b2c3d4"*4)+iptc(2,5,b"FIRSTTITLE")
        d2=iptc(2,5,b"SECONDTITLE")
        body=b"Photoshop 3.0\x00"+res(0x0404,d1)+res(0x0404,d2)+res(0x1234,b"keepme",b"PHUT")+b"TRAIL"
        jpg=b"\xff\xd8\xff\xed"+struct.pack(">H",len(body)+2)+body+b"\xff\xd9APPENDED"
        self.assertEqual(m.detect_fbmd(jpg)["count"],1)
        clean,rep=m.strip_fbmd_jpeg(jpg)
        self.assertEqual(rep["removed"],1)
        for keep in (b"FIRSTTITLE",b"SECONDTITLE",b"keepme",b"TRAIL",b"APPENDED"):
            self.assertIn(keep,clean)
        self.assertEqual(clean.count(b"SECONDTITLE"),1)
    def test_truncated_and_own_canary(self):
        with self.assertRaises(ValueError): m.detect_fbmd(b"\xff\xd8\xff")
        png=stella_pixel.write_png(4,4,bytes(48))
        tagged=m.add_weird_metadata(png)
        self.assertEqual(m.detect_fbmd(tagged)["count"],0)
        with self.assertRaises(ValueError): m.add_weird_metadata(png[:-12])
        with self.assertRaises(ValueError): m.add_weird_metadata(tagged,"fbmd12345678")
