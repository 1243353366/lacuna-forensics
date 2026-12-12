"""Benign weird image-metadata tools for the owner's own images.

Detect/strip Meta-style FBMD values in IPTC metadata (value always
redacted to a hash prefix), strip PNG text chunks, and add a disclosed
WEIRD-CANARY metadata tag to one's own JPEG/PNG. No tracking of other
people, no forging FBMD/Content Seal, no pixel-watermark removal claim:
metadata stripping cannot remove a pixel watermark.
"""
import hashlib, re, struct, zlib
FBMD_RE=re.compile(rb'^FBMD[0-9A-Fa-f]{8,}$')

MAX_BYTES = 20_000_000
WEIRD = "WEIRD-CANARY disclosed own-image metadata; not a platform identifier; not tracking"

def _redacted(v: bytes):
    return {"present": True, "length": len(v),
            "sha256_prefix": hashlib.sha256(v).hexdigest()[:12],
            "value": None, "verdict": None}

def _jpeg_segments(data):
    if len(data) > MAX_BYTES: raise ValueError("file too large")
    if data[:2] != b"\xff\xd8": raise ValueError("not JPEG")
    segs, pos = [], 2
    while pos < len(data):
        if data[pos] != 0xFF: raise ValueError("bad JPEG marker")
        start=pos
        while pos < len(data) and data[pos]==0xFF: pos+=1  # fill bytes
        if pos>=len(data): raise ValueError("truncated marker")
        marker=data[pos]; pos+=1
        if marker==0x00: raise ValueError("stuffed byte outside scan")
        if marker==0xDA:
            segs.append((marker,data[start:])); break
        if marker==0xD9:
            segs.append((marker,data[start:pos]))
            if pos<len(data): segs.append((None,data[pos:]))  # trailing preserved
            break
        if marker==0x01 or 0xD0<=marker<=0xD7:
            segs.append((marker,data[start:pos])); continue
        if pos+2>len(data): raise ValueError("truncated segment")
        ln=struct.unpack(">H",data[pos:pos+2])[0]
        if ln<2 or pos+ln>len(data): raise ValueError("segment out of bounds")
        segs.append((marker,data[start:pos+ln])); pos+=ln
    return segs

def _iptc_datasets(iptc):
    out, pos = [], 0
    while pos + 5 <= len(iptc):
        if iptc[pos] != 0x1C: break
        rec, ds = iptc[pos+1], iptc[pos+2]
        ln = struct.unpack(">H", iptc[pos+3:pos+5])[0]
        hdr = 5
        if ln & 0x8000:
            n = ln & 0x7FFF
            if n > 4 or pos + 5 + n > len(iptc): break
            ln = int.from_bytes(iptc[pos+5:pos+5+n], "big"); hdr = 5 + n
        if pos + hdr + ln > len(iptc): break
        out.append((rec, ds, iptc[pos:pos+hdr+ln], iptc[pos+hdr:pos+hdr+ln]))
        pos += hdr + ln
    return out, iptc[pos:]

def _photoshop_resources(payload):
    if not payload.startswith(b"Photoshop 3.0\x00"): return None,None
    pos,resources=14,[]
    while pos+11<=len(payload):
        sig=payload[pos:pos+4]
        if sig not in (b"8BIM",b"PHUT",b"AgHg",b"DCSR"):
            return resources,payload[pos:]  # unknown trailing preserved verbatim
        uid=struct.unpack(">H",payload[pos+4:pos+6])[0]
        name_field=1+payload[pos+6]
        if name_field%2: name_field+=1
        size_at=pos+6+name_field
        if size_at+4>len(payload): return resources,payload[pos:]
        size=struct.unpack(">I",payload[size_at:size_at+4])[0]
        data_at=size_at+4
        if data_at+size>len(payload): return resources,payload[pos:]
        total=data_at-pos+size+(size%2)
        iptc=payload[data_at:data_at+size] if sig==b"8BIM" and uid==0x0404 else None
        resources.append((sig,uid,payload[pos:pos+total],iptc))
        pos+=total
    return resources,payload[pos:]

def _rebuild_app13(resources, trailing=b""):
    body = b"Photoshop 3.0\x00" + b"".join(r[2] for r in resources) + trailing
    return b"\xff\xed" + struct.pack(">H", len(body) + 2) + body

def _rebuild_iptc_resource(iptc):
    body = b"8BIM" + struct.pack(">H", 0x0404) + b"\x00\x00" \
        + struct.pack(">I", len(iptc)) + iptc + (b"\x00" if len(iptc) % 2 else b"")
    return body

def detect_fbmd(data: bytes):
    findings=[]; unchecked=[]
    if data[:2]==b"\xff\xd8":
        for marker,seg in _jpeg_segments(data):
            if marker==0xDA and b"FBMD" in seg: unchecked.append("app13_after_sos_or_scan")
            if marker!=0xED: continue
            resources,_t=_photoshop_resources(seg[4:])
            if resources is None:
                if b"FBMD" in seg: unchecked.append("non_photoshop_app13_unparsed")
                continue
            if _t and b"FBMD" in _t: unchecked.append("app13_trailing_unparsed")
            for sig,uid,raw,iptc in resources:
                if iptc is None: continue
                datasets,_tail=_iptc_datasets(iptc)
                if _tail and b"FBMD" in _tail: unchecked.append("iptc_malformed_tail_unparsed")
                for rec,ds,_r,val in datasets:
                    if (rec,ds)==(2,40) and FBMD_RE.match(val.strip()):
                        findings.append({"container":"jpeg_iptc_instructions",**_redacted(val.strip())})
        for marker,seg in _jpeg_segments(data):
            if marker!=0xED and re.search(rb"(?<![A-Za-z0-9])FBMD[0-9A-Fa-f]{8,}(?![A-Za-z0-9])",seg):
                unchecked.append(f"jpeg_segment_{marker:02x}_fbmd_shaped_unchecked" if marker is not None else "trailing_fbmd_shaped_unchecked")
        # non-Instructions IPTC datasets carrying token
        for marker,seg in _jpeg_segments(data):
            if marker!=0xED: continue
            resources,_t=_photoshop_resources(seg[4:])
            if not resources: continue
            for sig,uid,raw,iptc in resources:
                if iptc is None: continue
                datasets,_tail=_iptc_datasets(iptc)
                for rec,ds,_r,val in datasets:
                    if (rec,ds)!=(2,40) and re.search(rb"FBMD[0-9A-Fa-f]{8,}",val):
                        unchecked.append("iptc_non_instructions_fbmd_shaped_unchecked")
    elif data[:8]==b"\x89PNG\r\n\x1a\n":
        budget=[200000]
        for typ,chunk in _png_chunks(data):
            if typ not in (b"tEXt",b"iTXt",b"zTXt") and re.search(rb"(?<![A-Za-z0-9])FBMD[0-9A-Fa-f]{8,}(?![A-Za-z0-9])",chunk):
                unchecked.append(f"png_{typ.decode('latin-1')}_fbmd_shaped_unchecked")
            text=None
            if typ==b"tEXt" and b"\x00" in chunk: text=chunk.split(b"\x00",1)[1]
            elif typ==b"iTXt": text=chunk  # keyword/lang/translated + utf8 text; token scan bounded below
            elif typ==b"zTXt" and b"\x00" in chunk:
                try:
                    d=zlib.decompressobj(); text=d.decompress(chunk.split(b"\x00",1)[1][1:],min(100001,budget[0]+1)); budget[0]-=len(text)
                    if len(text)>100000 or d.unconsumed_tail: unchecked.append("ztxt_too_large_capped"); text=text[:100000]
                except Exception: unchecked.append("ztxt_unreadable")
            if text:
                for tok in re.findall(rb"(?<![A-Za-z0-9])FBMD[0-9A-Fa-f]{8,}(?![A-Za-z0-9])",text):
                    if len(findings)>=100: unchecked.append("findings_truncated_at_100"); break
                    findings.append({"container":"png_text",**_redacted(tok)})
    else: raise ValueError("only JPEG/PNG")
    return {"fbmd":findings,"count":len(findings),"unchecked_containers":unchecked,
      "verdict":None,"note":"Shape-checked FBMD value; presence directly_present, purpose unknown; metadata says nothing about pixel watermarks."}

def strip_fbmd_jpeg(data: bytes):
    if detect_fbmd(data)["count"]==0:
        return data,{"removed":0,"unchanged":True,"verdict":None,
          "note":"no shape-checked FBMD found; byte-identical return; unchecked containers listed by detect_fbmd"}
    out,removed=[b"\xff\xd8"],0
    for marker,seg in _jpeg_segments(data):
        if marker!=0xED: out.append(seg); continue
        resources,trailing=_photoshop_resources(seg[4:])
        if resources is None: out.append(seg); continue
        new_resources=[]; changed=False
        for sig,uid,raw,iptc in resources:
            if iptc is None:
                if uid==0x0425 and sig==b"8BIM":
                    new_resources.append((sig,uid,raw,None))  # digest handled below
                else: new_resources.append((sig,uid,raw,None))
                continue
            datasets,tail=_iptc_datasets(iptc); kept=[]
            for rec,ds,r,val in datasets:
                if (rec,ds)==(2,40) and FBMD_RE.match(val.strip()):
                    removed+=1; changed=True
                else: kept.append(r)
            new_iptc=b"".join(kept)+tail
            if new_iptc==iptc:
                new_resources.append((sig,uid,raw,iptc))
            elif new_iptc:
                # preserve Pascal name field from raw resource
                name_field=1+raw[6]
                if name_field%2: name_field+=1
                name=raw[6:6+name_field]
                rebuilt=b"8BIM"+struct.pack(">H",0x0404)+name+struct.pack(">I",len(new_iptc))+new_iptc+(b"\x00" if len(new_iptc)%2 else b"")
                new_resources.append((sig,uid,rebuilt,new_iptc))
        if changed:
            new_resources=[r for r in new_resources if not(r[0]==b"8BIM" and r[1]==0x0425)]
        if new_resources or trailing: out.append(_rebuild_app13(new_resources,trailing))
    return b"".join(out),{"removed":removed,"verdict":None,
      "note":"Own-image strip; other parsed/unknown resources and trailing data preserved; stale IPTC digest removed if changed; pixel watermark untouched; APP13 after SOS not rewritten."}

def _png_chunks(data):
    if len(data) > MAX_BYTES: raise ValueError("file too large")
    if data[:8] != b"\x89PNG\r\n\x1a\n": raise ValueError("not PNG")
    pos, out = 8, []
    while pos + 12 <= len(data):
        ln = struct.unpack(">I", data[pos:pos+4])[0]
        typ = data[pos+4:pos+8]
        if pos + 12 + ln > len(data): raise ValueError("chunk out of bounds")
        chunk = data[pos+8:pos+8+ln]
        crc = struct.unpack(">I", data[pos+8+ln:pos+12+ln])[0]
        if zlib.crc32(typ + chunk) & 0xffffffff != crc:
            raise ValueError("CRC mismatch")
        out.append((typ, chunk)); pos += 12 + ln
        if typ == b"IEND":
            if pos != len(data): raise ValueError("trailing data after IEND")
            break
    else:
        raise ValueError("missing IEND")
    if not out or out[0][0] != b"IHDR": raise ValueError("missing IHDR")
    return out

def _png_chunk(typ, chunk):
    return struct.pack(">I", len(chunk)) + typ + chunk + \
        struct.pack(">I", zlib.crc32(typ + chunk) & 0xffffffff)

def strip_png_text(data: bytes):
    kept, removed = [], 0
    for typ, chunk in _png_chunks(data):
        if typ in (b"tEXt", b"iTXt", b"zTXt"): removed += 1
        else: kept.append(_png_chunk(typ, chunk))
    return b"\x89PNG\r\n\x1a\n" + b"".join(kept), {"removed": removed, "verdict": None}

def add_weird_metadata(data: bytes, note: str = WEIRD):
    if re.search(r"(?i)fbmd|content[\s_-]*seal|c2pa|content[\s_-]*credentials|\bmeta\b|ai[\s_-]*generated|verified", note):
        raise ValueError("refusing platform-identifier/watermark claim note")
    if "\x00" in note: raise ValueError("NUL in note")
    try: payload=note.encode("latin-1")[:500]
    except UnicodeEncodeError as e: raise ValueError("note must be latin-1") from e
    _det=detect_fbmd(data)
    if _det["count"] or any("fbmd_shaped_unchecked" in u or "unparsed" in u for u in _det["unchecked_containers"]):
        raise ValueError("strip existing/unchecked FBMD-shaped value first; disclosed tag would mislead")
    if data[:2]==b"\xff\xd8":
        _jpeg_segments(data)
        com=b"\xff\xfe"+struct.pack(">H",len(payload)+2)+payload
        return data[:2]+com+data[2:]
    if data[:8]==b"\x89PNG\r\n\x1a\n":
        chunks=_png_chunks(data); out=[b"\x89PNG\r\n\x1a\n"]
        for typ,chunk in chunks:
            if typ==b"IEND": out.append(_png_chunk(b"tEXt",b"WeirdCanary\x00"+payload))
            out.append(_png_chunk(typ,chunk))
        return b"".join(out)
    raise ValueError("only JPEG/PNG")
