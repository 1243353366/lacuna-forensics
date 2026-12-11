# AI breadcrumb analyzer + Human Artifact Taxonomy

Artifacts that assisted/automated generation *can* leave behind —
and the human artifacts around them. Separate from attribution/intent
analysis (`docs/breadcrumbs.md`): this module catalogues what is in
the artifact, never who or what made it.

**The trap, stated first: personality != identity, pattern != proof.**
No authorship verdict, no identity attribution, no detector score or
authorship probability anywhere in the output, under any name.
`verdict: null`. Presence is `directly_present`; meaning is at most
`plausible_explanation`, with ordinary explanations first (verbose
human, template, formatter/linter, non-AI code generator, fixture).

## Categories and taxonomy classes

Two independent axes. Category answers "help or burden?":
`helpful` / `nuisance` / `forensic`. Taxonomy class answers "what
kind of human artifact is this?":

| Taxonomy class | Meaning | Reliability* |
|---|---|---|
| `accidental_disclosure` | residue/leak-shaped artifacts, incl. dangerous secret-like ones | medium; dangerous presence high |
| `behavioral` | process patterns — explicitly not identity | low |
| `deliberate_provenance` | records left on purpose (low-key clever/helpful) | medium |
| `personality` | humor/voice residue — explicitly not identity | low |

\* `reliability_rating` = how reliably the artifact class supports
*interpretation* (presence vs meaning), labelled with its basis in
every finding. It is not an authorship or identity measure. Voice is
copyable and performable; process shape is produced by humans,
templates, formatters, and assisted tools alike.

- **Dangerous**: secret-like assignments, bearer tokens, private-key
  markers, AWS access-key ids (AKIA/ASIA/ABIA/ACCA), AWS secret
  assignments, JWT-shaped tokens, internal hostnames, home/build paths
  with usernames. Flagged `dangerous: true` with `risk_severity`
  (security/privacy risk) and `security_privacy_risk` text. Values
  are redacted only — never emitted, including from artifact
  metadata (id/location/corroboration) and identifier examples.
  Raw matched lines are never emitted at all. Fixture/decoy/rotated
  values look identical to live ones; a human checks liveness and
  rotates anything real.
- **Behavioral patterns**: unresolved references, defensive density,
  overengineering, generic comments, repetitive naming, boilerplate,
  TODO/placeholder, weak test assertions, inconsistent conventions,
  dead code, generic errors, uniform structure, dependency sprawl.
  Process questions only.
- **Low-key clever/helpful (boost value)**: intentional provenance,
  decision comments (why/tradeoff), regression tests, schemas,
  stated assumptions/uncertainty, reproducible metadata (seed, pins,
  lockfile/environment), generated-file headers, ADR/review/CI
  references, hashes. `helpful_boost: true` and a separate
  `maintenance_provenance_value` (0–3).
- **Funny personality residue**: joke names, "here be dragons",
  "works on my machine", frustration/apology comments. Tone only.

## Schema (per finding, aggregated per artifact × pattern)

`artifact_id, category, taxonomy_class, reliability_rating,
dangerous, risk_severity, security_privacy_risk, establishes,
suggests, maintenance_provenance_value, helpful_boost, pattern_type,
location, kind, lines, observed_pattern, frequency, scope,
scope_artifact_count, nuisance_score, forensic_value, evidence_class,
evidence_label, provenance_evidence, label, interpretation_label,
alternative_explanations, confidence, corroboration, limitations,
examples, would_falsify`

Separate fields, never collapsed:

- `nuisance_score` (reader/maintainer burden) vs `forensic_value`
  (helps reconstruct production) vs `maintenance_provenance_value`
  vs `risk_severity` vs `reliability_rating`. Ordinal rubrics 0–3 /
  labelled tiers, per pattern type; `frequency`/`scope` describe the
  instance. Report distributions are separate; there is no combined
  or total score.
- `establishes` (what the pattern's presence proves) vs `suggests`
  (what it merely hints at) vs `alternative_explanations`.
- **Stylistic evidence is never promoted to provenance evidence.**
  Enforced in code: stylistic findings always carry
  `provenance_evidence: false` and label
  `stylistic_only_not_provenance`, or
  `stylistic_corroborated_not_provenance` when corroboration
  (supplied, or a co-located provenance record) is recorded in its
  own field. Only provenance-class patterns (generated headers,
  provenance records, explicit uncertainty, decision/regression/
  schema/reproducible records) carry `provenance_evidence: true` —
  and even those prove a record is present, not that it is true.

Unresolved references ("hallucinated API" shape): imports/calls are
checked against definitions in the supplied local Python artifacts
where feasible (from-imports of supplied modules, attribute calls on
supplied modules, bare calls to undefined names). Labelled
`unresolved_reference` — **not proof of invention**. Installed
packages, dynamic imports, generated code, and incomplete snapshots
produce them innocently.

## Good breadcrumbs, made intentional

Every report ends with `recommendations` (present/absent in scan):
ADRs, decision comments (why), regression tests, schemas, stated
assumptions, reproducible metadata, review records. The point of
breadcrumb forensics is not only catching accidents; it is leaving
deliberate, checkable provenance for the next reader.

## Baseline method: manual vs AI-assisted vs heavily-generated

Rates mean little alone. Compare like with like, descriptively:

1. **Label by provenance, never by prediction.** A sample is
   "manual", "AI-assisted", or "heavily-generated" only if records
   independent of this tool establish it (author disclosure, commit/
   review history, generation logs). **Never use classifier or
   detector predictions — including this tool's own patterns — as
   ground truth.** That is circular: it calibrates the tool against
   itself.
2. **Match the confounders**: language, task type, artifact size,
   template/formatter/linter in use, team conventions, era. Verbose
   human code is the standing false positive: defensive, generic-
   commented, uniform, over-abstracted code is written by careful
   humans and required by some style guides.
3. **Build the baseline from labelled samples you control**:
   synthetic labelled samples (written/generated for calibration,
   labelled at creation) for pattern sanity; provenance-labelled
   real samples for rates. Keep calibration and evaluation samples
   disjoint; report n, matching criteria, and rates per 1,000 lines
   per pattern (`pattern_rates`, `compare_ai_breadcrumb_baselines`)
   side by side — differences are listed, never classified.
4. **Calibrate on synthetic labelled samples only** until
   provenance-labelled real data exists, and say so. Synthetic
   performance is not real-world validation. No threshold in this
   module was tuned on real labelled data; thresholds are disclosed
   heuristics (e.g. defensive density ≥ 4 signals and ≥ 15% of
   non-empty lines), not measured optima.
5. **Read distributions, not verdicts.** A subject inside the
   manual baseline's range on every pattern is unremarkable; a
   subject outside it has earned questions about process, not a
   conclusion about authorship. Helpful/forensic artifacts
   (provenance records, stated limitations) count in the subject's
   favour as maintenance value regardless of origin.

Honest limits: pattern regexes are shallow (no AST/dataflow beyond
local definition lookup; Python-only unresolved-reference checks);
snapshot mode sees descriptions/file names only; thresholds are
heuristics; humor and voice markers are culturally loaded and easily
imitated; dangerous detection is pattern-shaped, not a secret
scanner (use a dedicated one for that).

## Use

```bash
PYTHONPATH=src python3 -m lacuna ai-breadcrumbs --path ./some-repo
PYTHONPATH=src python3 -m lacuna ai-breadcrumbs --snapshot snap.json --json
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

Library: `lacuna.analyze_ai_breadcrumbs(artifacts)`,
`lacuna.compare_ai_breadcrumb_baselines(baseline, subject)`.
Bounds: 5,000 artifacts, 200KB each, 20M total chars, 2,000
findings; `--path` traversal is symlink-contained and `--snapshot`
size-capped, shared with `breadcrumbs`.

**Web parity: not implemented.** The browser analyzer
(`web/breadcrumbs.js`) covers accidental breadcrumbs only; AI/
taxonomy analysis is Python + CLI only. Recorded as PARTIAL in
`docs/validation.md`, not claimed otherwise.
