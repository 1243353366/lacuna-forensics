# Breadcrumb forensics

Accidental artifacts in public text: secret-like assignments (quoted,
unquoted incl. compound env names like AWS_SECRET_ACCESS_KEY, bearer
tokens, AWS access-key ids, JWT-shaped tokens),
TODO/FIXME near secret vocabulary, build/home paths with usernames,
internal hostnames, hard-coded user-agents, borrowed-from and
named-person references, debug/admin bypass patterns, disabled
features, frustration comments, timestamped comments, joke variable
names, author markers, FBMD-shaped IPTC metadata identifiers in text
(value redacted, purpose unknown — see `docs/meta-image-metadata.md`),
and emoji/marker signatures repeated across repos.

**Redaction is mandatory.** A suspected secret value is never
printed — including when it appears in artifact metadata
(repo/kind/location), which is redacted with the same patterns plus
any secret value found in the artifact text before it can reach a
report or export. Findings carry type, repo, location, line, and a SHA-256
prefix of the matched value only — enough to correlate the same
value across artifacts, not enough to recover it (short values are
in principle dictionary-attackable from a hash; treat reports as
sensitive anyway and rotate anything real).

Presence is `directly_present`; meaning is at most
`plausible_explanation`. Every finding lists competing explanations
ordinary-first: joke/fixture/example, accidental leak, ego
signature, genuine breadcrumb, false flag, deliberate rat-out.
`verdict: null`. No attribution verdict.

## Use

Web (any public author/repo, analysis in browser, public API only,
no tracking, no IP storage by the page):
https://1243353366.github.io/lacuna-forensics/

CLI, offline:

```bash
PYTHONPATH=src python3 -m lacuna breadcrumbs --snapshot snap.json
PYTHONPATH=src python3 -m lacuna breadcrumbs --path ./some-repo --json
PYTHONPATH=src python3 -m unittest discover -s tests -v
node --test tests-js/*.test.mjs
```

Web user mode is shallow (descriptions only, up to 100 repos);
owner/repo mode adds recent commit messages and README. Web fetches
time out (15s), JSON/README bodies are bounded, and collection stops
when the API rate budget is exhausted (partial labelled). CLI
`--path` traversal is bounded and symlink-contained to the given
root; `--snapshot` is size-capped before reading.

Python `lacuna.breadcrumbs.analyze_breadcrumbs` and JS
`web/breadcrumbs.js` implement the same pattern set (parity tested
on shared sample types; hash fallback in non-secure contexts is
labelled `fnv…`, not SHA-256). Python additionally gates each
pattern behind a necessary-condition trigger substring checked once
per artifact (performance only; equivalence to the ungated pattern
set is regression-tested). JS is ungated; browser inputs are far
smaller (descriptions/commits/README, bounded in `web/app.js`).

## Worked example, redacted (2026-12-11)

Owner's collected account snapshot (49 repos, descriptions +
top-level names, 81 artifacts): **zero breadcrumb findings.**
Local text scan of four pre-existing public repos (causation,
cognitive-stylometry-lab, one-pixel-tollbooth, strata-agents):
24 findings — author markers 7 (mostly citation/author fields in
docs/datasets), TODO/FIXME 6, borrowed-from 5, debug-pattern words
3 (supply-chain docs/code discussing bypasses), build-path
username 2 (independent-report JSON paths), internal hostname 1
(honeyfile decoy). No secret assignments. Ordinary explanations
(fixture, documentation, decoy-by-design) are live for every one;
meaning not established. This summary is committed because values
are redacted and locations are public; raw scan output stays local.
