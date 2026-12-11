# Threat model and limits

## What Lacuna is for
Incomplete, contradictory, potentially manipulated log evidence: finding
absences where records were due, contradictions between systems, and
stating exactly what can and cannot be claimed.

## What it cannot do
- Prove intent, guilt, identity, or lying. Ever. By design.
- Detect a contradiction whose counterpart record is absent from the
  supplied evidence: no comparison is possible. Synthetic recall 0.667
  is the honest number there, not a bug to hide.
- Detect leading/trailing absence (before the first / after the last
  observed record). No bounding gap exists to detect.
- Distinguish deletion from rotation/retention/downtime without external
  records. It lists ordinary explanations first for this reason.
- Verify clock-skew bounds. Intervals are only as honest as the bounds
  supplied; a lying bound produces confident nonsense, labelled with its
  assumption.
- Prove originals were truthful. The hash chain is tamper-evident for
  what was supplied, after supply. A hash of a lie is a well-preserved lie.
  RFC 3161 timestamping is the upgrade path for existence-before-a-time.

## Adversarial inputs considered
- Malformed JSONL, non-object records, unhashable/wrong field types,
  mixed seq types, malformed windows, string/NaN skew or heartbeat:
  validated/coerced at ingest and analysis, recorded as errors, treated
  as absent, never crashes. Output is strict JSON (no NaN/Infinity).
- Deep nesting (>100 levels, incl. parser-breaking ~10000-deep JSON and
  self-referential direct structures): field nulled or line skipped,
  recorded as an ingest error, never a RecursionError. Extreme finite
  values (ts/skew 1e308, seq 1e999, huge-int timestamps): overflowing
  intervals rejected and recorded, non-finite seq/ts recorded as
  errors; the report stays strict-JSON serializable.
- Huge sequence gaps (e.g. seq 1 -> 10^9): reported as exact count +
  range with listing capped at 100; evaluation uses range arithmetic.
  No memory blow-up.
- Tampered or reordered records after chaining: hash mismatch detected,
  including underscore-prefixed fields (only the engine's own
  `_line`/`_ts` are excluded from the hashed body). Truncated or
  extended chains are detected when verified against the records or a
  recorded head/entry-count; without that anchor truncation is
  undetectable and verification reports it as not checked.
- Same-source lifecycle progressions (started -> finished) are not
  reported as established contradictions.
- Duplicate sequence numbers with different contents: flagged as conflict,
  not resolved.
- Extreme skew bounds: intervals widen; order contradictions correctly
  disappear instead of overclaiming.
- Explainable absences (retention/rotation windows): labelled explainable,
  never counted suspicious in evaluation.

## Misuse risk
The uncomfortable part: a tool that maps gaps and contradictions could be
used to insinuate wrongdoing from ordinary log loss. The guardrails —
ordinary-first explanations, falsifiers, self-attack, `verdict: null` —
exist because that insinuation is the failure mode. Removing them makes
a different, worse tool.

## GitHub archaeology surface
- The only network surface is `lacuna github`: fixed host
  `api.github.com`, redirects off-host or off-HTTPS refused, Authorization stripped on any redirect, no user-supplied URLs,
  no HTML scraping. Public data only; private records excluded and
  counted, never fetched. Optional token from `LACUNA_GITHUB_TOKEN`
  env only, header-only, never stored/logged/cached/echoed.
- Rate limits respected from headers; 403/429 stops collection with a
  labelled partial snapshot. Bounded pagination/repo/enrichment caps;
  truncation labelled. Cache holds public bodies + non-sensitive
  headers only.
- Adversarial metadata (unicode, huge descriptions, malformed API
  JSON, wrong types) is bounded/coerced/recorded; analysis is a pure
  function of the snapshot and strict-JSON safe.
- Self-learning store is local counts only (no text, no identity, no
  upload path), poison-capped per subject, clearable in one command.
  Misuse risk is insinuation about a person from metadata patterns;
  guardrails (labels, ordinary-first, Carey guardrail, verdict null)
  are the mitigation, as above.

## Breadcrumb surface
- Public artifacts only; web UI fetches api.github.com public
  endpoints from the visitor's browser, bounded (100 repos, 30
  commits, README capped), rate-limit partial labelled. No tracking,
  no storage by the page; the API host necessarily sees the visitor
  address to answer (disclosed on page).
- Redaction mandatory: suspected secret values never emitted, only
  type/location/SHA-256 prefix. Short values are dictionary-
  attackable from hashes in principle; reports are sensitive,
  rotate anything real. This tool must not become the leak.
- Misuse risk is attribution insinuation from stray comments;
  guardrails (ordinary-first competing explanations incl. joke/
  fixture/false-flag, verdict null, no attribution verdict) apply.

## Leak surface (all layers)
What connections/visits/probes disclose — temporal, implementation,
infrastructure, behavioral, accidental — and the six attribution
levels (connection / device / provider / infrastructure / operator /
person) that must never be collapsed: `docs/leak-taxonomy.md`.
Analyzer bound restated there: request-side signals sent to our own
endpoint or supplied/public records only, no fingerprinting visitors
beyond disclosed, no active probing.
