"""Metadata fragility + harmless attacker/defender screenshot game.

Synthetic simulation only. No forgery of real FBMD/C2PA credentials,
no tracking, no external callback. Forgery *verification* logic:
unsigned metadata (FBMD-shaped value, PNG text, EXIF) can be written
by anyone, so presence verifies nothing; C2PA verification requires
signature + hard-binding validation against a trust list, which this
module does NOT perform (presence of manifest markers only, labelled).
"""
import html, json

# transform -> layer -> expected survival (qualitative, sourced in doc)
FRAGILITY = {
 "screenshot": {"fbmd_iptc": "lost (new file, containers not copied)",
   "c2pa_manifest": "lost", "exif_xmp": "usually lost",
   "pixel_watermark": "may survive, detector-dependent",
   "lsb_canary": "lost if resized/shifted/recompressed; survives exact-pixel PNG"},
 "metadata_strip": {"fbmd_iptc": "removed by a full metadata stripper (this repo stripper removes FBMD only)", "c2pa_manifest": "removed by full stripper",
   "exif_xmp": "removed by full stripper", "pixel_watermark": "untouched",
   "lsb_canary": "untouched"},
 "recompress_jpeg": {"fbmd_iptc": "often dropped by re-encode",
   "c2pa_manifest": "removed/invalid hard binding",
   "exif_xmp": "pipeline-dependent", "pixel_watermark": "may survive",
   "lsb_canary": "destroyed"},
 "crop_third_half": {"fbmd_iptc": "survives if container copied",
   "c2pa_manifest": "hard binding invalid unless re-signed",
   "exif_xmp": "survives if copied",
   "pixel_watermark": "Reuters: Meta preview detector missed 55% of 40 cropped Muse images",
   "lsb_canary": "destroyed (positions shift)"},
 "reupload_meta": {"fbmd_iptc": "observed unchanged on re-upload (IPTC 2019; Brave 2026)",
   "c2pa_manifest": "platform-dependent, often dropped",
   "exif_xmp": "mostly removed, rights fields retained (IPTC 2019)",
   "pixel_watermark": "unknown for ordinary photos",
   "lsb_canary": "destroyed by recompression"},
}

def verify_claim(kind, present, signature_valid=None, hard_binding_valid=None, signer_trusted=None):
    """What presence can and cannot verify. Verdict always None."""
    if kind in ("fbmd", "exif", "xmp", "png_text", "weird_canary"):
        return {"kind": kind, "present": bool(present),
          "validation_passed": False, "authenticity_verified": False, "verdict": None,
          "reason": "unsigned metadata: anyone with a metadata editor can "
                    "write/copy/remove it; presence is directly_present, "
                    "origin/purpose unknown"}
    if kind == "c2pa":
        ok = bool(present and signature_valid and hard_binding_valid and signer_trusted)
        return {"kind": kind, "present": bool(present),
          "validation_passed": ok, "authenticity_verified": False, "verdict": None,
          "reason": "C2PA verifies only if claim signature validates to a "
                    "trusted signer AND hard binding matches these exact "
                    "bytes; manifest presence alone verifies nothing; "
                    "absence means unknown, not fake"}
    if kind == "pixel_watermark":
        return {"kind": kind, "present": bool(present),
          "validation_passed": False, "authenticity_verified": False, "verdict": None,
          "reason": "detector positive is evidence for that system; "
                    "negative after crop/edit is weak (fragility)"}
    raise ValueError("unknown kind")

def detect_c2pa_markers(data: bytes):
    if len(data)>20_000_000: raise ValueError("file too large")
    found=[]; unsupported=False
    if data[:2]==b"\xff\xd8":
        pos=2
        while pos<len(data):
            if data[pos]!=0xFF: break
            while pos<len(data) and data[pos]==0xFF: pos+=1
            if pos>=len(data): break
            marker=data[pos]; pos+=1
            if marker==0xDA or marker==0xD9: break
            if marker==0x01 or 0xD0<=marker<=0xD7: continue
            if pos+2>len(data): break
            ln=int.from_bytes(data[pos:pos+2],"big")
            if ln<2 or pos+ln>len(data): break
            if marker==0xEB and data[pos+2:pos+4]==b"JP": found.append("jpeg_app11_jumbf_candidate")
            pos+=ln
    elif data[:8]==b"\x89PNG\r\n\x1a\n":
        import zlib as _z
        pos=8; first=True
        while pos+12<=len(data):
            ln=int.from_bytes(data[pos:pos+4],"big"); typ=data[pos+4:pos+8]
            if pos+12+ln>len(data): break
            chunk=data[pos+8:pos+8+ln]
            crc=int.from_bytes(data[pos+8+ln:pos+12+ln],"big")
            if _z.crc32(typ+chunk)&0xffffffff!=crc: break
            if first and typ!=b"IHDR": break
            first=False
            if typ==b"caBX": found.append("png_cabx_candidate")
            pos+=12+ln
            if typ==b"IEND": break
    else: unsupported=True
    return {"markers":found,"unsupported_format":unsupported,
            "signature_validated":False,"verdict":None,
            "note":"container candidate only; use a real C2PA validator + trust list"}

def contradictions(records):
    if not isinstance(records,list) or len(records)>1000: raise ValueError("records bound")
    out=[]
    for r in records:
        if not isinstance(r,dict): raise ValueError("record must be dict")
        claim,obs=r.get("claim",{}),r.get("observed",{})
        if isinstance(claim,dict) and isinstance(obs,dict) and (len(claim)>100 or len(obs)>100):
            raise ValueError("record field bound")
        if not isinstance(claim,dict) or not isinstance(obs,dict): raise ValueError("claim/observed dict")
        def _rk(k): return k if isinstance(k,str) and "fbmd" not in k.lower() and len(k)<=80 else "redacted"
        diffs=[_rk(k) for k in claim if k in obs and (claim[k]!=obs[k] or type(claim[k]) is not type(obs[k]))]
        missing=[_rk(k) for k in claim if k not in obs]
        extra=[_rk(k) for k in obs if k not in claim]
        diffs=diffs+extra
        rid=r.get("id")
        if not isinstance(rid,(str,int)) or (isinstance(rid,str) and ("fbmd" in rid.lower() or len(rid)>80)): rid="redacted"
        out.append({"id":rid,"happy_path":bool(claim) and not diffs and not missing,
          "contradictions":diffs,"missing_observed":missing,"verdict":None,
          "competing":["ordinary: re-encode/export changed fields",
            "stale metadata copied from another file",
            "deliberate metadata editing (unsigned layers)",
            "detector/parser error","missing observation, not consistency"] if diffs or missing else
            ["consistent record","copied consistent metadata"]})
    return out

MOVES = [
 ("attacker", "screenshot", "New file: FBMD/C2PA/EXIF containers lost; pixel watermark may survive."),
 ("defender", "hash_original", "Keep SHA-256 of original + external record; derivative hash differs, chain preserved."),
 ("attacker", "crop", "Hard binding invalid; Content Seal detector missed 55% cropped in Reuters test."),
 ("defender", "soft_binding_lookup", "Watermark/fingerprint lookup may recover manifest; recovery is not proof alone."),
 ("attacker", "forge_fbmd_synthetic", "Unsigned FBMD-shaped text is writable by anyone — in this game, synthetic only."),
 ("defender", "verify_signature", "FBMD presence verifies nothing; C2PA needs signature + hard binding + trust."),
 ("attacker", "strip_metadata", "Metadata layers gone; pixels untouched."),
 ("defender", "disclose_canary", "Disclosed own-image canary + detector; uncertainty stated, no tracking."),
]

def simulate(moves=None):
    if moves is not None and not isinstance(moves,(list,tuple)): raise ValueError("moves list")
    chosen = [m[1] for m in MOVES] if moves is None else list(moves)
    unknown=[m for m in chosen if m not in {x[1] for x in MOVES}]
    if unknown: raise ValueError(f"unknown moves {unknown}")
    by={m[1]:m for m in MOVES}
    log=[dict(zip(("side","move","effect"),by[m])) for m in chosen]
    return {"synthetic": True, "harmless": True, "external_callback": False,
            "log": log, "verdict": None,
            "lesson": "metadata is fragile and forgeable; signed hard binding "
                      "is precise but brittle; soft binding recovers, not proves"}

def render_html():
    rows = "".join(
        f"<tr><td>{html.escape(s)}</td><td>{html.escape(m)}</td>"
        f"<td>{html.escape(e)}</td></tr>" for s, m, e in MOVES)
    frag = html.escape(json.dumps(FRAGILITY, indent=1))
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Metadata fragility game (harmless simulation)</title>
<style>body{{font-family:system-ui,sans-serif;line-height:1.5;margin:1rem}}table{{border-collapse:collapse}}th,td{{border:1px solid #666;padding:.4rem;text-align:left}}pre{{overflow:auto}}</style></head>
<body><h1>Attacker vs defender: metadata fragility game</h1>
<p>Harmless synthetic simulation. No tracking, no external callback,
no real credential forgery. <strong>Instruction: screenshot this page</strong>,
then check what survived — the screenshot is a new file; this page's
metadata does not travel with it. That is the lesson.</p>
<p>Synthetic dog: 🐶 (pixels only in your screenshot; provenance unknown).</p>
<table><caption>Attacker and defender moves</caption><tr><th scope="col">Side</th><th scope="col">Move</th><th scope="col">Effect</th></tr>{rows}</table>
<h2>Fragility matrix</h2><pre>{frag}</pre>
<p>FBMD presence verifies nothing (unsigned). C2PA verifies only with
valid signature + hard binding + trusted signer. Absence = unknown,
not fake. Verdict: none.</p></body></html>"""
