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
| Performance | PARTIAL | Huge-gap timing measured; no systematic benchmark suite |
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
| Accessibility | PARTIAL | Semantic HTML, skip link, aria-live status, focus outline, labelled input; no axe/WAVE run in this pass |
| HTML validation | UNTESTED | No validator run here; markup kept minimal |
| Live Pages/API | UNTESTED | Pages not yet enabled at commit time; API mocked by design in tests, fetch code inspected |
