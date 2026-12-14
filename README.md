# Lacuna

**Forensics of absence.** A forensic engine for incomplete, contradictory,
potentially manipulated evidence — leaked by accident, honest on purpose.

Most tools search logs for what is there. Lacuna investigates what
*isn't*: missing sequence numbers, silent heartbeats, systems that disagree
about the same event. Then it does
the uncomfortable part — it attacks its own conclusions, lists ordinary
explanations first, and refuses to issue a verdict.

Knowing the difference between **suspicious**, **explainable**, and
**provable** is the whole product.

## What it does

- **Absence detection** — sequence gaps and heartbeat gaps, but only
  where a record was due. No expectation, no inference. An absence is
  labelled explainable iff a supplied retention/rotation/downtime
  window overlaps the open interval between its bounding records (the
  period the missing records were due); a window covering only the
  next record does not explain the missing middle. Leading/trailing
  absence (before the first or after the last observed record) is
  undetectable and is never inferred. Huge gaps are reported as exact
  count + range with a capped listing, never expanded.
- **Contradiction detection** — same event, conflicting state/kind across
  systems; claimed order that is impossible even allowing stated
  clock-skew bounds; duplicate sequence numbers with different contents.
  A single source reporting sequential states (started -> finished) is
  a lifecycle progression, labelled `plausible_explanation`, not an
  established contradiction.
- **Interval timeline** — every timestamp becomes an interval under a
  per-source skew bound. No fake exact cross-source order: timeline
  list order is a display sort, not established event order (the report
  says so); order is established only where intervals are disjoint
  (`definitely_before`).
- **Provenance hash chain** — evidence and transformations chained with
  SHA-256 over the full record body. Tamper-evident for what was
  supplied, including truncation/extra entries when verified against
  the records or the head/entry-count recorded at creation (without
  that anchor, truncation is undetectable and verification says so).
  A hash of a lie is a well-preserved lie; the chain proves handling,
  not truth.
- **Epistemology labels** — every conclusion is `directly_present`,
  `logically_established`, `plausible_explanation`, or
  `insufficient_or_contradictory`, with qualitative confidence tiers,
  competing explanations (ordinary first), and what would falsify it.
- **Adversarial self-attack** — a pass that attacks each conclusion and
  really downgrades weak `plausible_explanation` conclusions to
  `insufficient_or_contradictory`, preserving the original label.

## Guardrails

- No verdicts. `verdict` is always `null`.
- No guilt, no intent, no lie detection, no credibility score.
- No invented probabilities. Numbers only where measured, with method.
- Malformed input is recorded, never silently dropped.

## Quickstart

Stdlib-only Python 3.10+. No dependencies, because evidence tools should
not phone home to a package registry.

```bash
PYTHONPATH=src python3 -m lacuna demo       # Ghost in the Logs
PYTHONPATH=src python3 -m lacuna evaluate   # synthetic evaluation
PYTHONPATH=src python3 -m lacuna github <username>          # any public author
PYTHONPATH=src python3 -m lacuna github --repo owner/name   # any public repo
PYTHONPATH=src python3 -m lacuna github --snapshot snap.json  # offline, zero network
PYTHONPATH=src python3 -m lacuna ai-breadcrumbs --path ./some-repo  # helpful/nuisance/forensic + taxonomy
PYTHONPATH=src python3 -m lacuna recon --snapshot recon.json  # authorized recon, offline default
PYTHONPATH=src python3 -m lacuna generate --out ghost.jsonl --truth ghost.truth.json
PYTHONPATH=src python3 -m lacuna analyze ghost.jsonl --heartbeat 60 --skew api=17 --skew db=50 \
  --explainable-window 1700000000:1700003600:retention-rotation
PYTHONPATH=src python3 -m unittest discover -s tests -v
node --test tests-js/*.test.mjs
```

Library:

```python
from lacuna import analyze, ingest_lines
records, errors = ingest_lines(open("logs.jsonl"))
report = analyze(records, errors, skew={"api": 17}, heartbeat_interval=60,
                 explainable_windows=[{"start": 0, "end": 3600,
                                       "reason": "retention rotation"}])
```

Record format (JSONL): `source`, `seq`, `ts` (epoch or ISO-8601),
optional `event_id`, `kind`, `state`, `after` (claimed predecessor event).
`seq` must be an int or integral float (3.0 -> 3; 3.5 is unusable and
recorded). Naive ISO-8601 timestamps (no offset) are assumed UTC — a
disclosed assumption; supply an offset if the source was not UTC.
Adversarial field types are validated/coerced at ingest, recorded as
errors, and never crash analysis. Output is strict JSON (no NaN).

## Ghost in the Logs (synthetic demo)

Three systems (api, db, monitor), heartbeats, transactions, planted
sequence gaps, a heartbeat gap, state contradictions, clock skew, a
manipulated duplicate, and one explainable retention gap. Ground truth
is generated separately from the evidence.

### Evaluation — honest numbers, synthetic only

20 seeds, analyzer given skew bounds and the explainable window:

| Detection | Precision | Recall |
|---|---|---|
| Unexplained sequence gaps (per missing record) | 1.000 (140 TP, 0 FP) | 1.000 (0 FN) |
| State contradictions | 1.000 (40 TP, 0 FP) | 0.667 (20 FN) |
| Explainable-gap records flagged suspicious | 0 | — |

Method honesty: the gap score counts heartbeat deletions as true
positives (they also create sequence gaps). Not scored: heartbeat-gap,
duplicate-seq, and order-contradiction detection. The contradiction
misses are structural in the generator: flipped records whose
counterpart comparison is unavailable in the supplied evidence cannot
be detected — a contradiction you cannot see is not one you may claim.
Synthetic performance is not real-world validation.

## GitHub archaeology

Any public author, any public repo — public data only, fixed API host,
rate-limit partials labelled, responses cached, private records
excluded even in offline snapshots. Bulk-touch windows,
alphabetical-script detection, provenance classes, multi-author
structure, metadata absence, boundary syntax vs vocabulary,
validation stratification, naming genealogy. Every claim labelled,
competing explanations ordinary-first, verdict null, no diagnosis or
credibility score (Carey guardrail in every report).

Self-learning is a local counts-only store the user controls: pattern
presence and rate observations per subject, never text or identity,
never uploaded, one subject = one observation per pattern (poison
cap), synthetic counts separate, baseline labelled uncalibrated until
n is sufficient, one-command clear. Learning never upgrades a label
into a verdict. Details and limits: `docs/github-archaeology.md`.
Breadcrumb forensics on any public author/repo, in browser:
https://1243353366.github.io/lacuna-forensics/ — paste a username,
owner/repo, or URL; public API only, analysis client-side, no
tracking, suspected secrets redacted (hash prefix only). User mode
is shallow (descriptions only); owner/repo adds commits + README. CLI:
`lacuna breadcrumbs --snapshot snap.json | --path ./repo`.
Details: `docs/breadcrumbs.md`.

AI/human artifact taxonomy (`lacuna ai-breadcrumbs --path/--snapshot`):
helpful vs nuisance vs forensic artifacts across accidental-disclosure /
behavioral / deliberate-provenance / personality classes, each with a
labelled reliability rating, dangerous artifacts flagged with risk
severity (values redacted), establishes vs suggests kept separate,
nuisance/forensic/maintenance values never collapsed, stylistic
evidence never promoted to provenance, and recommendations for
deliberate provenance records. Personality != identity, pattern !=
proof: no authorship verdict, no detector score. Python/CLI only —
web parity not implemented. Details and baseline method:
`docs/ai-breadcrumbs.md`.

Authorized reconnaissance intelligence (`lacuna recon --snapshot
recon.json`, offline by default, zero network): explicit approved
scope per asset with a named authorization reference, discovery
permission separate from testing permission, DNS/TLS/HTTP/API/cloud/
identity/behavioral observations, correlation across independent
layers, drift and negative-space anomaly detection, SHA-256 evidence
hashes, adjudication into confirmed facts / plausible hypotheses /
false positives / unresolved, and exposure/sensitivity/confidence/
persistence/reachability/reproducibility/impact reported separately,
never collapsed. No exploitation, credential attacks, enumeration,
authentication bypass, or port scanning under either permission.
Details: `docs/recon.md`.

Worked example on a real public account — a 29-repo alphabetical
bulk touch, hypothesis tested component by component:
`docs/case-study-nov3.md`.

## Architecture

```
src/lacuna/engine.py     ingest, interval timeline, absence, contradiction,
                         provenance chain, epistemology, self-attack
src/lacuna/synthetic.py  Ghost in the Logs generator + separate ground truth
src/lacuna/evaluate.py   synthetic evaluation, method published with numbers
src/lacuna/github.py     public GitHub archaeology + counts-only learning
src/lacuna/breadcrumbs.py accidental-breadcrumb patterns, redacted
src/lacuna/ai_breadcrumbs.py AI/human artifact taxonomy, no authorship verdict
index.html + web/        GitHub Pages UI (public API, client-side)
src/lacuna/cli.py        demo | analyze | generate | evaluate | github
tests/                   unit + adversarial (malformed, tamper, extreme skew,
                         explainable absence must not overclaim)
docs/research.md         verified sources, what each supports, limits
docs/epistemology.md     the four labels and the rules
docs/threat-model.md     limits, adversarial inputs, misuse risk
docs/validation.md       validation matrix (125-method taxonomy, relevant subset)
docs/github-archaeology.md  public-only collection, self-learning, guardrails
docs/ai-breadcrumbs.md      artifact taxonomy, baseline method, limits
docs/case-study-nov3.md  real-account bulk-touch case study, labelled claims
docs/leak-taxonomy.md    all-layers leaks, attribution levels, analyzer bounds
docs/recon.md            authorized recon intelligence, scope/permissions/metrics
docs/positive-negative-relational-space.md  space framework + opposite-instructions experiment
docs/scope-and-test-quality.md  scope buckets + test-quality criteria (count is not coverage)
src/lacuna/recon.py      asset/observation/correlation/anomaly/evidence/adjudication
```

## Honest limits

- Leading/trailing absence is undetectable: records missing before the
  first or after the last observed sequence number/heartbeat leave no
  bounding gap.
- Cannot distinguish deletion from rotation without external records.
- Intervals are only as honest as the skew bounds supplied.
- Hash chain proves handling after supply, not original truth.
  RFC 3161 timestamping is the upgrade path.
- Research basis and its limits: `docs/research.md`.

Experimental. Cutting edge in the sense that the edge is where the
evidence stops. It was not supposed to be public; it is anyway.

---

Part of a connected body of work on evidence, amplification, and extraction:
[Cage the Amplification](https://github.com/1243353366/cage-the-amplification) ·
[Causation](https://github.com/1243353366/causation) ·
[cognitive-stylometry-lab](https://github.com/1243353366/cognitive-stylometry-lab) ·
[Lacuna](https://github.com/1243353366/lacuna-forensics) ·
[one-pixel-tollbooth](https://github.com/1243353366/one-pixel-tollbooth) ·
[aadi-forge](https://github.com/1243353366/aadi-forge)
