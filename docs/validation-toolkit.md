# Validation toolkit: HTML/CSS, WAVE/axe, Python/Go line validation

Validation first, honest labels: PASS / FAIL / PARTIAL / **UNTESTED**
(unavailable validator is never a pass) / NOT APPLICABLE.

## HTML/CSS (metadata fragility game)

Checked 2026-12-12 on `examples/metadata-fragility-game.html`:
- PASS (local, stdlib): doctype, `lang="en"`, charset, viewport,
  title, single h1, table caption + `th scope="col"`, no script,
  no external references, no images (no alt-text surface),
  `html.parser` parses without error, CSS is one small style block
  (system font, line-height, table borders/padding, pre overflow).
- **WAVE: UNTESTED** — no WAVE tool/API access in this environment.
- **axe: UNTESTED** — no axe-core installed; `npx` exists but
  downloading axe-core is a supply-chain addition not taken for one
  static page. No WCAG conformance claim is made.
- Nu Html Checker / tidy / Stylelint: **UNTESTED** (unavailable).
- Contrast: not browser-rendered; default black-on-white text and
  #666 borders only, computed claim not made. **UNTESTED** rendered.

## SerenityOS / Ladybird browser research note

SerenityOS (Andreas Kling, 2018) built its own browser stack from
scratch: LibWeb (HTML/CSS/DOM/layout), LibJS, LibWasm. Ladybird spun
out as a cross-platform browser on those engines, later independent
of SerenityOS, using third-party plumbing (Skia, HarfBuzz, FFmpeg,
curl, OpenSSL) while the web platform itself is new code — not a
Chromium/Gecko/WebKit fork. Alpha reported November 2026 for macOS
Apple Silicon and Linux; project makes no security promises for the
alpha. Relevance here: a fourth independent engine is a useful
screenshot/rendering diversity target (different parser/layout/
compositing artifacts), but it is **not installed here — rendering
in Ladybird/SerenityOS is UNTESTED**, and alpha security posture
means no sensitive browsing.
Sources: https://productwatch.io/stories/ladybird-enters-alpha-the-first-new-browser-engine-in-years-is-now-something-you-can-download
https://dishantsharma.dev/blog/ladybird-shipped-a-fourth-engine-and-it-kind-of-works-3aoe

## Python line validation (this repo)

- `python3 -m py_compile forge/*.py tests/*.py` — syntax, every line parsed.
- `python3 -m unittest discover -s tests` — behavior + regressions.
- `git diff --check` — whitespace/conflict markers.
- Independent adversarial review probing edge cases (separate agent,
  requirements + diff + tests, find defects not validate).
- Not used / UNTESTED here: ruff, mypy (near-vacuous without
  annotations), coverage, mutation testing, Hypothesis property
  fuzzing. Each would earn its supply-chain surface before adoption;
  stdlib-only runtime is the current supply-chain position.
- Line-level discipline: bounds before parse, redaction before
  report, shape-check before claim, unchecked containers named,
  verdict None, unavailable = UNTESTED.

## Go line validation

- Present in repo: `go/canary` (mutex, allowlist/cap) with tests.
- **UNTESTED here: no Go toolchain in environment** (`go` not found).
  Intended gate when available: `gofmt -l .`, `go vet ./...`,
  `go test ./...`, race detector `go test -race ./...` for the
  mutex/concurrent paths. None of these were run; do not claim Go
  correctness from Python parity.
- Rust similarly UNTESTED (no toolchain): intended `cargo test`,
  `cargo clippy` when available.
