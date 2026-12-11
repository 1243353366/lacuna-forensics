# GitHub archaeology — any public author, any public repo

`lacuna github` generalizes a one-account forensic dataset (49 repos,
875 commits, a 21-repo alphabetical bulk-touch window) into a product
surface for **any** public GitHub author or repository. The patterns
are the same; the guardrails are the product.

```bash
PYTHONPATH=src python3 -m lacuna github <username>
PYTHONPATH=src python3 -m lacuna github --repo owner/name
PYTHONPATH=src python3 -m lacuna github --snapshot collected.json   # offline
PYTHONPATH=src python3 -m lacuna github <username> --out-snapshot snap.json
PYTHONPATH=src python3 -m lacuna github --clear-learning
```

## Safety: public data only

- Collection uses the GitHub REST API on a fixed host
  (`api.github.com`) over HTTPS only. Redirects off that host, to a
  non-HTTPS scheme (including same-host downgrade), or with embedded
  credentials/nonstandard port are refused, and the `Authorization`
  header is stripped on any redirect that is followed. No HTML
  scraping, no other hosts, no user-supplied URLs.
- Public data only. Records marked private (truthy `private`, or
  `visibility: "private"`) are excluded and counted, never fetched
  further — including in offline snapshots. There is no code path
  that attempts private-repo access.
- Unauthenticated by default. An optional token is read from the
  `LACUNA_GITHUB_TOKEN` environment variable only, sent as an
  `Authorization` header, and never stored, logged, cached, echoed, or
  included in snapshots/reports. Authenticated collection only raises
  rate limits; it does not widen what the tool will analyze.
- Rate limits are respected from `x-ratelimit-*` headers. On 403/429
  (or exhausted remaining budget) collection stops and returns a clean
  **partial** snapshot, labelled partial — never a crash, never a
  retry storm. Pagination and repo count are bounded
  (`--max-repos`, hard cap 1000); hitting the cap sets `truncated`.
- Responses are cached locally (`~/.cache/lacuna/github`, TTL 1h,
  `--no-cache` / `--cache-ttl` / `--cache-dir`) with timestamps.
  Cached: public response bodies plus etag/link/rate-limit headers.
  Never cached: credentials. A cache entry timestamped in the future
  is not fresh and is ignored.
- Enrichment (`--enrich-max`, default 20 repos) fetches recent commits
  (author strings, last commit) and root contents (README/test/CI
  surface) per repo. It is the first thing skipped when the rate
  budget runs out; unknown fields stay unknown.

## What it analyzes

Every finding is epistemology-labelled
(`directly_present / logically_established / plausible_explanation /
insufficient_or_contradictory`) with competing explanations,
ordinary first, and falsifiers. `verdict` is always `null`.

- **Inventory + coverage** — counts, languages, forks/archived,
  partial/truncated/excluded stated up front. Coverage caps every
  account-level claim.
- **Bulk-touch windows** — densest last-activity cluster within one
  hour. Timestamps present, cause not established (snapshot/migration,
  bulk maintenance, consolidation, coincidence).
- **Alphabetical-script detection** — a bulk window touched in
  alphabetical repo-name order establishes that a process iterated a
  sorted list. Purpose and operator are not established.
- **Provenance classes** — first commit predating repo creation
  (imported history) vs created-in-place. `created_at` is not project
  birth for the imported class.
- **Authorship structure** — distinct author strings, bot-like
  authors. Multi-author corpora invalidate single-writer stylometric
  attribution without per-commit separation (source monitoring).
- **Metadata absence** — missing description/license/README rates,
  unknown reported separately from absent. Silence is not admission,
  denial, consent, or intent.
- **Description genre** — boundary/negation clauses, hedges,
  first-person markers, evidence lexicon, agency verbs, and
  architecture vocabulary (guardrail/calibration/encoding) counted
  separately: architecture can be absent as vocabulary and present as
  grammar. Carey et al. (2015) guardrail: pronoun patterns license no
  trait inference (I-talk/narcissism r = .01). Metadata genre is not
  a person.
- **Validation stratification** — tests/CI surface presence.
  Presence is not verification; independent review is not observable
  from metadata.
- **Naming genealogy** — hyphenation rate, repeated name tokens as
  family candidates. Shared tokens suggest evolution-by-copy; they do
  not prove shared code.

No diagnosis, no trait labelling, no credibility score, no
abandonment verdicts. Inactivity has ordinary explanations
(finished, superseded, paused, migrated) and the report says so.

## Self-learning, safely

Each run can update a local counts-only store
(`~/.local/share/lacuna/learning.json`, `--learn-store`,
`--no-learn`, `--clear-learning` deletes it):

- **Counts only.** Per-subject pattern presence and rate observations.
  Never text, never names, never subject identity, never uploaded.
  There is no network path for the store.
- **Poison/drift caps.** One subject contributes at most one
  observation per pattern and per rate per run, regardless of repo
  count — a 1000-repo account cannot outweigh a 3-repo account.
  User-confirmed detector labels (`--confirmed-labels`) are
  allowlisted to known detectors and capped at 10 per detector per
  run.
- **Baseline comparison, labelled.** Reports compare the subject to
  prior subjects analyzed with this tool (not GitHub as a whole):
  `uncalibrated` below 10 subjects, `provisional` below 30,
  `field_baseline` at 30+. Baseline n and method are printed with
  every comparison.
- **Synthetic stays separate.** Synthetic calibration counts live in
  their own section and never mix with field counts.
- **Learning cannot upgrade claims.** Baselines describe prior
  subjects; they never change an epistemic label, never produce a
  probability about a person, and never produce a verdict.
- A corrupt store is reported and left in place, not silently
  destroyed; `--clear-learning` is the explicit delete. A parseable
  store is sanitized on load to allowlisted counts only: injected
  text/names and unknown keys are dropped, pattern counts are clamped
  to the subject count, and rate sums are clamped so no baseline
  mean can exceed 1.
- Repeat runs inflate the baseline: because no subject identity is
  stored, re-analyzing the same author/repo counts as another subject
  observation each run and cannot be deduplicated. Use `--no-learn`
  for repeat runs of a subject already counted.

## Offline mode

`--snapshot FILE` analyzes a previously collected JSON snapshot with
zero network: our snapshot schema, `{"repos": [...]}`, or a bare repo
list (e.g. an enriched archaeology export). Offline snapshots are
bounded like API collection: at most 1000 repos are analyzed (excess
labelled `snapshot_cap_exceeded`, `truncated: true`) and the CLI
refuses snapshot files over 10 MiB. This is also how the test suite
runs — mocked API responses, no live network in tests.

## Limits

- Metadata-genre analysis only unless enrichment/snapshots supply
  more. Description word counts are usually far below any meaningful
  stylometric sample floor; genre description is defensible, deeper
  claims are not, and the report's self-attack says so.
- Author dates are not push dates; push-event data decays.
  Reconstruction gets harder with time (evidence half-life).
- Root-contents enrichment sees `.github` presence, not workflows
  inside it; CI can remain unknown rather than absent.
- Commit enrichment samples the most recent 100 commits; first-commit
  and authorship claims are bounded accordingly and labelled sampled.
