# Meta image metadata vs pixel watermark: FBMD and Content Seal

Two different mechanisms, often conflated. **Metadata** travels beside
the pixels and can be stripped without touching them. A **pixel
watermark** lives in the pixels; stripping metadata does nothing to
it. Observed / inferred / unknown kept separate; verdict None.
Tools here are for the owner's own images only: detect (redacted),
strip, and add a disclosed weird tag. No tracking other people, no
forging FBMD or Content Seal, no watermark-removal claim.

## FBMD: hidden identifier in IPTC metadata (verified)

- IPTC's Photo Metadata Working Group tested Facebook in spring 2019:
  most uploaded metadata was removed (XMP entirely; only rights fields
  retained in IIM/EXIF), and two IIM fields came back with values
  Facebook apparently inserted. The **Instructions** field (exiftool:
  "Special Instructions") started with `FBMD`; when another user
  downloaded and re-uploaded the image, the value **did not change**.
  The separate **Job Id** field looked like a unique identifier and
  **did change** on re-upload by another user. IPTC found no Facebook
  documentation of either value's role and made no assumption about
  its use. https://iptc.org/news/what-does-facebook-do-with-your-photo-metadata/
- Brave repeated the test in July 2026, found the identifier still
  present, and from desktop version 1.98 automatically removes it when
  saving an image and uploads a clean copy when uploading (original on
  disk untouched). Brave is explicit that Meta has not revealed what
  the identifier is for and that **it is possible Meta does not use it
  for tracking**; the cross-account linkage scenario (pseudonymous
  Instagram account connected to a friend's Facebook post and its
  real-name network) is Brave's stated risk model, not an established
  Meta practice. https://brave.com/privacy-updates/40-remove-tracking-metadata/
- Caveat (reported, unresolved): one Linux test read Brave's stripper
  as flag-gated/disabled by default in a 1.99 build; Brave had not
  confirmed that reading. Treat "automatic in 1.98" as Brave's claim,
  version/platform dependent, mobile not yet covered.
  https://tbreak.com/brave-removes-meta-hidden-photo-id/

So: FBMD persistence across download/re-upload is **directly
observed** (2019, re-verified 2026). Purpose is **unknown**.
Tracking use is **plausible, not established**. Ordinary explanations
stay live: internal content/dedup/moderation bookkeeping, legacy
pipeline artifact, rights-management plumbing.

## Content Seal: invisible pixel watermark on AI images (verified, bounded)

- Meta states photorealistic Meta AI images get visible markers plus
  **both invisible watermarks and metadata** embedded in the file, and
  names IPTC metadata + invisible watermarks as the invisible markers.
  https://about.fb.com/news/2024/02/labeling-ai-generated-images-on-facebook-instagram-and-threads/
- For Muse Image, Meta's Content Seal is described as an invisible
  watermark embedded in every generated image, claimed detectable even
  after cropping. Reuters tested the preview detector on 40 Muse
  Image generations: all originals verified, but **55% failed to
  verify after cropping to roughly one-third to one-half** of original
  size. Meta responded the tool was a preview, designed to survive
  common edits, signal may be lost on heavy cropping.
  https://incidentdatabase.ai/reports/7507/ (Reuters report summary;
  original: Reuters, 2026-07-10)
- Stable Signature (FAIR/Inria, ICCV 2023) is **research**, a method
  rooting an invisible signature in a latent-diffusion decoder,
  reported robust in its own evaluation (e.g. >90% detection cropped
  to 10% content at FPR <1e-6). It is not evidence that any specific
  deployed Meta product uses that exact method or achieves those
  numbers in production. https://ai.meta.com/research/publications/the-stable-signature-rooting-watermarks-in-latent-diffusion-models/

Detector asymmetry: a **positive** Content Seal detection is evidence
for that system (false-positive rate not cited here); a **negative** on a cropped/edited file
is weak evidence of anything (Reuters miss rate). Absence of metadata
is evidence of nothing about pixels, and vice versa.

## Ordinary user photos: what is and is not established

- Established: FBMD metadata value added/persisting (above); most
  other metadata removed; platform recompression/resizing alters
  pixels as a side effect of compression.
- Not established: any invisible pixel watermark used to track
  ordinary user-uploaded photos. No source verified here shows that.
  Recompression changing pixels is not watermarking. Claim status:
  **unknown / no evidence found**, not "proven absent."

## Weird benign metadata manipulation (own images)

`src/lacuna/image_metadata.py` (mirrored in aadi-forge):

- `detect_fbmd(data)` — JPEG IPTC Instructions / PNG text; value
  redacted to length + SHA-256 prefix, never printed.
- `strip_fbmd_jpeg(data)` — surgically removes only shape-checked FBMD
  Instructions datasets (all IPTC resources), preserves other
  parsed/unknown resources and trailing data, removes stale IPTC
  digest when changed; APP13 after SOS is reported unchecked, not rewritten; bounded
  segment parsing, scan data kept verbatim.
- `strip_png_text(data)` — removes tEXt/iTXt/zTXt chunks, CRC-checked.
- `add_weird_metadata(data)` — adds disclosed `WEIRD-CANARY` tag to
  own JPEG (COM segment) or PNG (tEXt). Refuses platform-identifier/watermark-claim notes
  (FBMD/Content Seal/Meta AI verified, any case; no forging) and
  refuses to tag a file still carrying FBMD. Weird because visible
  to metadata readers, invisible to viewers, disclosed as itself.

Limits: JPEG support is segment-level (no decode/re-encode, pixels
untouched); PNG text only; neither tool detects or removes Content
Seal or any pixel watermark; stripping FBMD from your own copy does
not unlink anything Meta may already have recorded server-side.

## Fragility, C2PA, forgery verification

C2PA Content Credentials are cryptographically verifiable provenance:
assertions wrapped in a digitally signed claim, bound to content by
**hard bindings** (cryptographic hashes uniquely identifying the
asset/part) and optionally **soft bindings** (fingerprint or invisible
watermark, not statistically unique). Trust rests on signer identity
behind the signing key. https://spec.c2pa.org/specifications/specifications/2.0/specs/C2PA_Specification.html

Fragility is structural: metadata lives in containers beside pixels,
so a new file that does not copy containers (screenshot, many
exports/re-encodes) loses EXIF/XMP/C2PA/FBMD alike; hard bindings are
brittle by design (changes outside excluded ranges invalidate), soft bindings exist
to recover a separated manifest, not to prove integrity alone.
Pipeline studies report manifest loss on re-save/resize/convert
(dev.to screenshot test covered EXIF/XMP containers, not C2PA
signature validation); treat exact rates as
sample/pipeline-specific, not universal.
https://dev.to/checkaifree/what-survives-a-screenshot-a-small-reproducible-test-of-exif-xmp-and-c2pa-metadata-onb
https://easybyte.es/lab/studies/s3/paper.pdf

Forgery verification, plainly:
- **FBMD / EXIF / XMP / PNG text: unsigned.** Anyone with a metadata
  editor can write, copy, or remove them. Presence verifies nothing
  about origin or purpose. (This repo refuses to forge FBMD-shaped
  values and never prints detected values.)
- **C2PA: verifies only when** claim signature validates to a trusted
  signer **and** hard binding matches these exact bytes. Manifest
  presence alone verifies nothing; absence means unknown, not fake.
  `detect_c2pa_markers` is presence-only (JPEG APP11/PNG caBX
  candidates), signature validation UNTESTED/not performed here.
- **Pixel watermark:** detector positive is evidence for that system;
  negative after crop/edit is weak (Reuters 55% cropped miss, above).

Opposite breadcrumbs (`contradictions`): happy-path records where
claim and observed fields agree, versus contradictions (date/AI/hash
mismatch) with ordinary explanations first — re-encode, stale copied
metadata, unsigned-layer editing, parser error. Verdict None.

Harmless game: `src/lacuna/metadata_game.py` (mirrored in aadi-forge with HTML example) — attacker/defender moves
(screenshot, crop, strip, synthetic forge vs hash-original, soft-binding
lookup, verify-signature, disclosed canary), instruction to screenshot
the page itself and see metadata not travel. Synthetic, no external
callback, no real credential forgery, no tracking.

Shape assumption: FBMD detection requires `FBMD` + at least 8 hex chars; sources establish only FBMD + long string, so hex shape is uncited and non-hex/lowercase variants would be missed (unchecked containers are reported). JPEG/PNG structural validation is segment/chunk-level, not full decode.

Breadcrumb integration: `fbmd_metadata` pattern Python+JS, redacted, purpose unknown, verdict null.
