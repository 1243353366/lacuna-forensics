# Validation matrix

Against the 125-method validation taxonomy supplied by Aadi
(2026-12-11). Only the relevant subset is applied; statuses are
PASS / FAIL / PARTIAL / UNTESTED / BLOCKED / INCONCLUSIVE /
NOT APPLICABLE. **No method is claimed that was not run.** Evidence
below is from the fix pass on top of `fb00de0` plus the re-review
fix pass on top of `7460c36` (40 tests, demo, evaluate, seeded fuzz)
unless stated otherwise. GitHub archaeology pass (any public author/repo, counts-only self-learning) adds 23 mocked-API tests (68 Python + 2 JS total, no live network in tests); rows updated below where the network/learning surface changes a status.

Automated tests, static checks, and separate review are different
sources of confidence and are listed separately.

## Foundational (1-15)

| # | Method | Status | Evidence |
|---|---|---|---|
| 1 | Syntax | PASS | `py_compile` all `src/lacuna/*.py` + tests; AST parse clean |
| 2 | Formatting | PARTIAL | No formatter configured/run in this repo; style kept consistent manually. Not claimed as enforced |
| 3 | Linting | UNTESTED | No linter installed/configured here (ruff/flake8 absent). Grep-level dangerous-API scan done instead (see SAST) |
| 4 | Type checking | UNTESTED | No mypy/pyright run; annotations are partial. Runtime type validation at ingest is tested instead |
| 5 | Import | PASS | Package imports via `PYTHONPATH=src`; `__init__` exports resolve; CLI entry runs |
| 6 | Dependency | PASS | `pyproject.toml` declares zero runtime dependencies; stdlib only, verified by inspection + import |
| 7 | Configuration | PASS | CLI flags validated: bad skew/heartbeat/seeds/window produce clean errors (exit 2 / argparse), tested |
| 8 | Schema | PARTIAL | Record/parameter schema enforced at ingest (field coercion, errors recorded); no formal JSON Schema published |
| 9 | Build | PARTIAL | setuptools config present; package build (`python -m build`) not run in this pass |
| 10 | Unit | PASS | 63 unittest tests pass (engine + GitHub archaeology, mocked API, no live network in tests) |
| 11 | Basic integration | PASS | demo/analyze/generate/evaluate/github CLI paths exercised; github offline snapshot + clear-learning CLI tested; --json strict-JSON checked |
| 12 | Input | PASS | Adversarial input tests: unhashable fields, mixed seq types, malformed windows, string/NaN skew+heartbeat, NaN/Infinity JSON constants rejected; re-review: nesting capped at 100 levels (`_clean_value`/ingest/analyze, ~2000-deep JSON field nulled+recorded, ~10000-deep parser recursion recorded+skipped, direct nested list + self-referential structures recorded), seq=inf/1e999 recorded like ts=inf, huge-int ts/skew/heartbeat recorded not crashed |
| 13 | Output | PASS | Strict JSON output asserted (`allow_nan=False`) across tests incl. fuzz; verdict always null; labels always in LABELS; re-review: extreme finite ts±skew (1e308±1e308) interval rejected+recorded instead of inf, heartbeat gap/ratio overflow reported as null counts, library report always strict-JSON serializable (500-trial extreme-value fuzz probe) |
| 14 | Error handling | PASS | Missing file -> clean stderr + exit 2; bad CLI values -> parser error; malformed lines recorded, never silent |
| 15 | Documentation | PARTIAL | README/docs updated with semantics, limits, method honesty; no docs link-checker run (citation links canonicalized manually) |

## Intermediate (relevant subset of 16-35)

| Method | Status | Evidence |
|---|---|---|
| Regression | PASS | Regression tests for every review defect (huge gap, window endpoints, crashes, chain truncation, lifecycle, seeds, self-attack downgrade) |
| Boundary | PASS | Window endpoint cases (middle-only explainable; next-only/previous-only not), seq 1->10^9, extreme skew, empty input |
| Negative | PASS | Malformed JSON, non-object records, unusable fields, zero seeds rejected, missing file |
| Exception-path | PASS | Blocked/unusable params recorded not raised; CLI OSError paths return 2 |
| Memory/resource | PASS | Huge gap bounded: count+range, listing capped at 100, completes ~0.0s; evaluation via range arithmetic |
| Performance | PARTIAL | Benchmarked 2026-12-11 (see pass below): analyze 20k ~1s, github 1,000 repos <0.1s, breadcrumbs optimized 8.8-25x; no committed benchmark suite, timings are this-VM medians |
| Coverage | UNTESTED | stdlib `trace` could not run the suite in this environment; no coverage number claimed |
| Secret scanning | PARTIAL | Grep-level; GitHub token is env-only/header-only and a test asserts it never appears in snapshot or cache files. Not a dedicated scanner |
| SAST | PARTIAL | Grep-level. Network surface now exists by design: urllib only in github.py, fixed host api.github.com, off-host redirects refused, tested via mock opener URL assertions. No eval/exec/subprocess/pickle. Not a real SAST tool |
| API contract | PARTIAL | GitHub REST consumption tested against mocked responses (pagination, rate-limit 403 partial, 404, malformed JSON, enrichment). Live API not exercised in tests by design |
| E2E / database / state-transition / compatibility / cross-platform / load / stress / CI-CD / DAST / dependency-vuln scan | NOT APPLICABLE or UNTESTED | No server, database, or CI in this repo (NOT APPLICABLE: database, DAST, load). Cross-platform and CI UNTESTED — not run here |

## Advanced / adversarial (relevant subset of 36-60)

| Method | Status | Evidence |
|---|---|---|
| Fuzz | PASS | Seeded stdlib fuzz: 300 trials of junk-typed records/params; never crashes, strict JSON, verdict null, bounded missing_seq, chain verifies |
| Property-based (style) | PARTIAL | Hand-rolled property tests (contiguous => no gap; gap count exact over random ranges). Not Hypothesis; labelled style, not the real thing |
| Threat modeling | PASS | `docs/threat-model.md`: adversarial inputs, misuse risk, limits incl. truncation-without-anchor |
| Cryptographic | PARTIAL | SHA-256 hash chain tested for tamper/reorder/truncation/extra/underscore-field tamper. No signatures/timestamping implemented (RFC 3161 is upgrade path, not claimed) |
| Data integrity | PASS | Full-body hashing (only `_line`/`_ts` excluded); anchored verification; unanchored truncation explicitly reported not-checked |
| AuthN/AuthZ | PARTIAL | Optional env token header-only, never persisted (tested); public-only boundary: private records excluded incl. offline snapshots (tested). No accounts of our own |
| Mutation / differential / metamorphic / concurrency / chaos / pen-test / supply-chain / container / IaC | NOT APPLICABLE / UNTESTED | No concurrency, containers, or IaC (NOT APPLICABLE). Mutation/differential/pen-test UNTESTED — not run |

## Expert (relevant subset of 61-85)

| Method | Status | Evidence |
|---|---|---|
| Independent code review | PASS | Separate reviewer (did not write code) reviewed `fb00de0`, found HIGH/MEDIUM/LOW defects; this pass fixes them. Re-review of fixes is the parent's next step, not claimed here |
| Adversarial code review | PASS | Same review: OOM gap, window-endpoint bug, crash types, chain truncation, lifecycle overclaim — all reproduced as regression tests |
| Requirements traceability | PARTIAL | Each defect maps to a named regression test + doc change; no formal traceability matrix beyond this file |
| Deterministic replay / reproducibility | PASS | Demo run twice byte-identical (`cmp` clean); seeded generator/evaluation reproduce published numbers |
| Invariant | PARTIAL | Invariants asserted in fuzz (verdict null, labels valid, bounded listing, chain valid); not formally verified |
| Formal verification / model checking / symbolic execution / theorem proving | NOT APPLICABLE | Disproportionate for a stdlib experimental tool; not attempted, not claimed |

## AI (86-100)

| Method | Status | Evidence |
|---|---|---|
| Calibration honesty | PASS | Synthetic numbers published with method, unscored detectors named, zero-seed vacuous scores rejected, dynamic seed count in method string |
| Drift / poisoning (learning store) | PARTIAL | Counts-only store, one subject = one observation per pattern/rate, confirmed labels allowlisted+capped, synthetic separate from field, baseline labelled uncalibrated/provisional/field by n; all tested. Long-run drift behavior UNTESTED (no field history yet) |
| Dataset / leakage | PARTIAL | Learning store holds no text/identity (tested: subject name and description absent from store JSON); synthetic ground truth kept separate from evidence |
| Model evaluation / hallucination / prompt injection / etc. | NOT APPLICABLE | No ML model, no LLM in the loop. Self-learning is counting, not training |

## Forensics (101-115)

| # | Method | Status | Evidence |
|---|---|---|---|
| 101 | Hash | PASS | SHA-256 chain; tamper/reorder/underscore-field tests |
| 102 | Signature | NOT APPLICABLE | Not implemented; not claimed. Upgrade path only |
| 103 | Timestamp | PARTIAL | Interval timestamps under skew bounds; naive ISO assumed UTC disclosed. No trusted timestamping (RFC 3161 not implemented) |
| 104 | Chain of custody | PARTIAL | Hash chain over records+transformations with anchored verification; proves handling after supply, not original truth or custody before supply |
| 105 | Provenance | PASS | Provenance chain + transformations in every report; PROV-DM framing with its asserted-not-true limit |
| 106 | Metadata consistency | PARTIAL | Field-type/seq/ts consistency validated at ingest; no embedded-metadata (EXIF etc.) analysis — out of scope |
| 107 | Timeline reconstruction | PASS | Interval timeline, disjointness-only order claims, display-sort warning, order-contradiction tests incl. extreme-skew suppression |
| 108 | Log correlation | PASS | Cross-source event correlation, contradiction vs lifecycle distinction tested |
| 109 | Evidence completeness | PARTIAL | Absence detection where records due; leading/trailing absence undetectable and stated; completeness of supply itself cannot be proven |
| 110 | Authenticity | INCONCLUSIVE | By design: chain proves handling, not truth. "A hash of a lie is a well-preserved lie" |
| 111 | Tamper evidence | PASS | Tamper, reorder, truncation, extra-entry, underscore-field tests |
| 112 | Reproducibility | PASS | Deterministic demo; seeded evaluation reproduces 1.000/1.000 gap, 1.000/0.667 contradiction (20 seeds) |
| 113 | Forensic tool validation | PARTIAL | Synthetic evaluation with published method + adversarial tests; one real-account case study (`docs/case-study-nov3.md`) where diffs recovered ground truth — method illustration, not a benchmark, calibrates no rates; no accredited-lab validation |
| 114 | Analyst bias | PASS | Ordinary explanations first, deliberate deletion last/never selected, falsifiers on every conclusion, self-attack with real downgrades |
| 115 | Alternative hypothesis | PASS | Competing explanations on every conclusion; lifecycle vs contradiction; explainable-window semantics |

## Operational (116-125)

| Method | Status | Evidence |
|---|---|---|
| False positive / false negative | PARTIAL | Measured on synthetic only: gap FP 0/FN 0, contradiction FP 0/FN 20 (20 seeds). Real-world rates unknown |
| Event ordering | PASS | Interval disjointness only; sort != order disclosed in report and CLI |
| EDR telemetry / detection rules / alert pipeline / IR simulation / dedup / telemetry loss / security control | NOT APPLICABLE | Not a detection/alerting product; offline analysis library+CLI |

## Findings from this pass

Every review defect: method = independent adversarial review;
severity HIGH (OOM gap, window endpoints), MEDIUM (crashes, chain
truncation, lifecycle), LOW (honesty items). Remediation: code +
regression test + doc per defect. Retest: 40/40 tests pass, demo and
evaluate reproduce published numbers (gap precision/recall
1.000/1.000, 140 TP; contradiction 1.000/0.667, 40 TP/20 FN;
explainable flagged suspicious 0). Confidence: high for synthetic
behavior, explicitly not real-world validation.

Re-review pass (on top of `7460c36`): independent re-review found
deep-nesting RecursionError, extreme-finite interval overflow to inf,
and seq=inf silently nulled. Remediation: MAX_DEPTH=100 cap in
`_clean_value` with per-field ingest recording, parser-recursion
ingest error, CLI RecursionError guard; overflowing intervals
rejected and recorded, heartbeat overflow counts null; seq checked
against the original value so inf/1e999 is recorded like ts.
Regression tests per defect (8 added, 40 total). Retest: 40/40 pass,
demo unchanged (205 records, 7 findings, provenance valid), evaluate
reproduces 1.000/1.000 gap and 1.000/0.667 contradiction numbers.

GitHub archaeology pass: method = mocked-API unit/integration +
adversarial metadata tests. Evidence: 23 new tests (pagination cap/
truncation, any-author single repo, rate-limit partial, 404/malformed/
bad-name clean errors, token never in snapshot/cache, cache hit,
enrichment authors/surface, alphabetical-script detection,
bulk-without-alphabetical, multi-author/provenance/absence/strata,
private exclusion (incl. truthy/visibility variants) + adversarial
metadata strict JSON, redirect https-only + Authorization stripping
(same-host downgrade regression), future-cache rejection, offline
snapshot repo cap, poisoned learning-store load sanitization
(SECRETNAME injection, pattern/rate clamps), offline snapshot
formats, learning counts-only/baseline labels, poison cap,
synthetic/field separation, save/load/clear/corrupt store, CLI
snapshot+clear, one-source enforcement). Retest: 63/63 pass; demo and
evaluate numbers unchanged (see below). Live GitHub API behavior is
UNTESTED in this pass — tests mock it by design; offline analysis was
run against the real collected archaeology snapshot and reproduced
the 21-repo/36s alphabetical bulk window.

## Breadcrumb + web pass
| Method | Status | Evidence |
|---|---|---|
| Unit (breadcrumbs) | PASS | 8 Python tests: pattern types incl. unquoted/Bearer, redaction incl. secret in repo/kind/location metadata absent from JSON, repeated emoji, junk, private/visibility exclusion, CLI symlink containment + snapshot cap |
| JS logic | PASS | node --test tests-js/*.test.mjs 4/4: redaction incl. metadata/export, repeated author/user-agent markers, errors/truncated/self_attack parity, anchored parser (dot segments rejected, tree/query accepted) |
| Accessibility | PARTIAL | Semantic HTML, skip link, aria-live status, labelled input; 2026-12-11 manual+contrast pass fixed focus/dark-control/badge/skip defects (see below); axe/WAVE still UNTESTED, never run |
| HTML validation | PARTIAL | html.parser + manual checks 2026-12-11 (see below); tidy/Nu/html-validate UNTESTED/unavailable |
| Live Pages/API | UNTESTED | Pages not yet enabled at commit time; API mocked by design in tests, fetch code inspected |

## Performance + HTML/CSS/a11y pass (2026-12-11, validator families A-I + forensic custom)

Organized by validator family (A syntax, B type, C static,
D security, E runtime, F mutation, G architecture, H docs/interface,
I supply-chain, forensic custom). A validator that is unavailable
in this environment is **UNTESTED/unavailable, never passed**, and
was not installed for this pass (supply-chain cost counted).
Unavailable here: tidy, Nu HTML, html-validate, Stylelint, axe,
WAVE, Ruff, ESLint, mypy, Pyright, Semgrep, Bandit, Gitleaks,
markdownlint, Vale. Findings keep file/line. Structured result
fields: validator, category, passed, severity, findings, evidence,
confidence, execution_time.

### Benchmarks (Python 3.12.3, this VM, shared CPU; median of runs)

| Scenario | Before | After | Peak alloc |
|---|---|---|---|
| ingest 20k JSONL records | 331ms (n=5) | unchanged | — |
| analyze 20k realistic (skew+heartbeat) | 959ms (n=5) | unchanged | 27.4MB |
| analyze 20k stress: gaps (9,996 findings) | 1,132ms (n=3) | unchanged | — |
| analyze 20k stress: contradictions (10k) | 939ms (n=3) | unchanged | — |
| analyze 20k stress: duplicate-seq / same-event | 904ms / 976ms (n=3) | unchanged | — |
| github normalize 1,000 repos offline | 21ms (n=5) | unchanged | — |
| github analyze 1,000 repos (spread / all-bulk) | 73ms / 84ms (n=5) | unchanged | 2.6MB |
| breadcrumbs 100x10KB, findings cap hit | 1,015ms | 115ms | — |
| breadcrumbs 100x200KB benign (20MB) | 18,166ms | 800ms | 0.62MB |
| breadcrumbs 20x200KB single long line | 4,573ms | 179ms | — |
| breadcrumbs 5,000x2KB benign (10MB) | 9,282ms | 393ms | — |
| breadcrumbs 1x200KB dense TODO/secret | 188ms | 34ms | — |
| breadcrumbs 500x~8KB code-ish, mixed triggers | (new) | 466ms | — |
| breadcrumbs 20x200KB ALL trigger words present | (new) | 3,785ms | — |

Threshold judgement: analyze (20k in ~1s incl. stress shapes) and
GitHub snapshot (1,000 repos, the hard cap, in <0.1s) are fine for
the stated CLI use; no optimization warranted. cProfile hotspots
there are `canonical`/`_clean_value` (engine.py:101/71, provenance
chain + verify double-hash) and `normalize_repo`/`parse_ts`
(github.py:154, engine.py:111) — noted, not acted on, because the
absolute times are already interactive. Breadcrumbs at ~1s/MB
(18s for 20MB benign, 9.3s for 5,000 small files) was too slow at
its own stated bounds (5,000 artifacts x 200KB). Hotspot:
per-line x per-pattern regex loop plus ungated `_secret_values`
(breadcrumbs.py, cProfile: analyze_breadcrumbs tottime 1.25s +
_secret_values 0.55s of 2.07s for 10x200KB benign).

Fix (Python only, no Rust/Go — evidence did not warrant it):
necessary-condition trigger substrings per pattern checked once
per artifact against lowercased text; only candidate patterns run
per line; `_secret_values`/`_redact_metadata` gated the same way;
line scanning stops once the findings cap is full (findings/markers
were already frozen at cap; scanned/emoji counting unchanged).
8.8-25x on the scenarios above. Residual bound, honestly: text
containing every trigger word defeats the prefilter (~0.95s/MB,
3.8s for 4MB); findings cap usually binds first in trigger-dense
text, but a crafted all-triggers corpus at the absolute
5,000x200KB cap would still take minutes. Equivalence to the
ungated pattern set is regression-tested (fragment corpus vs
reference counts, cap behavior, benign large text).

### Structured validator results

| Validator | Category | Passed | Severity | Findings (file/line) | Evidence | Confidence | Time |
|---|---|---|---|---|---|---|---|
| compileall + AST parse | A syntax | PASS | — | none | src+tests compile; node --check web/*.js; json.tool examples | high | <1s |
| html.parser + manual (tidy/Nu/html-validate UNTESTED) | A syntax | PARTIAL | low | badge role=img masked text, index.html:27 (fixed) | balanced tags, doctype/lang/title/viewport, unique ids, heading order h1>h2, label/aria refs resolve; lxml strict parse rejects <main>/<section> (HTML4 DTD, validator limit, not a defect) | medium | <1s |
| Stylelint/W3C CSS | A syntax | UNTESTED | — | — | manual brace/declaration check only (12/12 braces) | — | — |
| mypy/Pyright | B type | UNTESTED | — | annotations on 2/84 src functions | unavailable; runtime ingest validation tested instead | — | — |
| AST unused-import scan (Ruff/Pylint UNTESTED) | C static | PARTIAL | low | unused `timezone` import, github.py:45 (fixed) | hand-rolled AST check, src+tests | medium | <1s |
| grep dangerous-API (Semgrep/Bandit UNTESTED) | D security | PARTIAL | — | no eval/exec/subprocess/pickle/shell hits; urllib only github.py fixed host; no innerHTML/eval sinks in web/ (pinned by test) | grep + test_web_static | medium | <1s |
| Gitleaks/secret scan | D/I | UNTESTED | — | — | unavailable; token-never-persisted + redaction tests exist | — | — |
| unittest + node --test | E runtime | PASS | — | none | 81 Python + 4 JS tests, demo/evaluate numbers unchanged | high | 0.5s + 0.2s |
| benchmark + cProfile + tracemalloc | E performance | PASS (after fix) | medium (breadcrumbs, fixed) | breadcrumbs.py per-line loop (fixed, see above) | table above, medians, peak alloc | high for this VM; shared-CPU variance noted | ~3.5min |
| mutmut/Cosmic Ray | F mutation | UNTESTED | — | — | unavailable; regression tests per defect instead | — | — |
| pydeps/Import Linter/deptry | G architecture | UNTESTED | — | zero runtime deps (pyproject) by inspection | unavailable; stdlib-only verified by import | medium | — |
| markdownlint/Vale/codespell | H docs | UNTESTED | — | — | unavailable; docs updated manually | — | — |
| axe/WAVE | H interface/a11y | UNTESTED | — | see manual findings below | unavailable, not run; do not read PARTIAL manual check as axe/WAVE pass | — | — |
| manual a11y + computed contrast | H interface/a11y | PARTIAL | medium (fixed) | focus outline #f5c400 on white 1.64:1 < 3:1, index.html CSS (fixed #005fcc 5.98:1, dark #8ab4ff 9.04:1); no color-scheme/control colors: dark-mode inherited #eee on UA-white input ~1.16:1 (fixed color-scheme + explicit colors); skip target not focusable + unstyled focus (fixed tabindex=-1 + focus style); input had no describedby hint (added) | WCAG luminance ratios: body 18.88/16.28, badge 11.49, dark link 9.04, pre 16.42/13.88; alt N/A (no <img> in page or JS DOM, pinned by test); label for=target, role=status live region, aria-labelledby results | medium (no AT/browser run) | <1s |
| OSV/Syft/Grype/Trivy SBOM | I supply-chain | UNTESTED | — | zero runtime dependencies to scan | unavailable; nothing installed for this pass | — | — |
| forensic custom: parity/redaction/evidence | forensic | PASS | — | none | gated-vs-ungated equivalence test; redaction incl. metadata; verdict null; demo provenance valid | high | in suite |

### Starting-stack recommendation (evidence-based, no stacking)

Adopt nothing by default; zero runtime dependencies stays. If a
gate is wanted, in order: (1) Ruff alone (A+C, dev-only, one tool
for lint/format/imports — would have caught github.py:45);
(2) Gitleaks (D/I — public repo whose product is secret redaction).
Defer mypy/Pyright until annotations exist (2/84 functions today;
would be noise), defer axe-core+jsdom npm chain for one static
page (occasional manual WAVE/axe instead — still UNTESTED until
actually run), defer mutmut/Hypothesis (hand-rolled fuzz +
per-defect regression already; revisit if engine logic grows).
Each addition is a supply-chain cost that must earn its place.

## AI breadcrumb + Human Artifact Taxonomy pass (2026-12-11)

`src/lacuna/ai_breadcrumbs.py` + `lacuna ai-breadcrumbs --path/--snapshot`
+ `docs/ai-breadcrumbs.md`. Categories helpful/nuisance/forensic;
taxonomy classes accidental_disclosure / behavioral /
deliberate_provenance / personality with labelled reliability ratings
(interpretation, not authorship). Dangerous artifacts flagged with
risk severity, values redacted only. Establishes vs suggests,
security/privacy risk vs maintenance/provenance value, and
nuisance/forensic scores are separate fields, never collapsed.
Personality != identity, pattern != proof; no authorship verdict or
detector score in output (pinned by tests). Recommendations for
deliberate provenance records in every report.

| Method | Status | Evidence |
|---|---|---|
| Unit + adversarial (ai-breadcrumbs) | PASS | 16 new tests: all 25 patterns, schema fields, taxonomy/reliability, dangerous redaction+severity incl. metadata (secret/AKIA/home-path/bearer/internal host absent from JSON), personality-not-identity, helpful boost, establishes-vs-suggests, recommendations present/absent, stylistic never promoted (with/without corroboration), no authorship/detector/combined-score keys, malformed + huge bounded (6,000 artifacts capped 5,000, 2MB text truncated, findings capped), baseline comparison descriptive-only, CLI path/snapshot/symlink containment. Metadata-only secret regression (location/artifact_id/corroboration) + AWS/JWT patterns added after review. Full suite 100 Python + 5 JS pass |
| Web parity | PARTIAL | Not implemented: browser analyzer covers accidental breadcrumbs only; AI/taxonomy is Python/CLI only. Stated in README + docs/ai-breadcrumbs.md |
| Calibration (AI 86-100) | UNTESTED | No labelled real-world baseline run; thresholds are disclosed heuristics, not tuned. Method doc requires provenance-labelled/synthetic-labelled samples only, never classifier predictions as ground truth. Self-scan of this repo (28 artifacts, 109 findings incl. docs-about-patterns false positives) is an illustration, not calibration |
| False positive/negative rates | UNTESTED | Unknown for every pattern; verbose human code is the expected false-positive class. No rate claimed |
| Performance | PARTIAL | Trigger-gated whole-text regex + aggregated counting after profiling (per-match loop and ungated secret scans removed); 16-test file ~2.5s dominated by the 5,000-artifact bound test, self-scan ~1.6s. No committed benchmark; trigger-dense corpora at the 20M-char cap will be slower |
| Lint / type checking / SAST / secret scanner | UNTESTED | Ruff/mypy/Semgrep/Gitleaks unavailable here, not installed (supply-chain cost); compileall + grep-level checks only, as above |
| Independent adversarial review | UNTESTED | Builder-authored pass; separate reviewer has not reviewed this module. Not claimed |

## Authorized recon pass (2026-12-11)

`src/lacuna/recon.py` + `lacuna recon --snapshot [--live] [--testing]`
+ `docs/recon.md`. Six layers (asset/observation/correlation/
anomaly/evidence/adjudication), offline snapshot default.

| Method | Status | Evidence |
|---|---|---|
| Unit + adversarial (recon) | PASS | 22 tests: authorization_ref required, expired scope analyzes nothing + live refused, unapproved asset/layer/no-discovery observations excluded and absent from report, forbidden actions (exploit/credential/enumeration/bypass/port-scan) denied when requested, offline default zero network (socket/opener patched to raise), negative-space/drift/contradiction/correlation adjudication, known-change false positive, metrics separate with basis and no combined/severity score keys, evidence chain deterministic + tamper check, sensitive values redacted, junk input strict JSON |
| Live collection bounds | PASS (mocked) | Exact declared asset only (one URL asserted), testing repeat requires per-asset testing_permission, instability stop after repeated 503, request cap + rate-limit sleep asserted. Live network UNTESTED in tests by design |
| Calibration / FP-FN rates | UNTESTED | Metrics are disclosed heuristics; no real-estate benchmark, no rate claimed |
| Independent adversarial review | UNTESTED | Builder-authored pass; separate reviewer has not reviewed this module. Not claimed |
