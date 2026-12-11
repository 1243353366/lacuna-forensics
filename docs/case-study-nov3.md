# Case study: the November 3 bulk touch

A worked example of Lacuna's method applied to a real public dataset:
the GitHub account `1243353366`, investigated 2026-12-11 from public
clones (`--bare --filter=blob:none`). Public repo names and commit
hashes only; no private data. Every claim is epistemically labelled
`directly_present / logically_established / plausible_explanation /
insufficient_or_contradictory`, competing explanations are listed
ordinary-first, and there is no person verdict and no diagnosis.
Verdict: `null`, as always.

This case study exists because an anomaly was noticed before it was
explained, and the explanation was not allowed to embed itself in the
dataset before it was established.

## The anomaly

An initial inventory found 21 repositories whose *last* commit fell
in a narrow window on 2026-11-03, around 21:00 EST, in alphabetical
repo-name order (`directly_present`). Competing explanations at that
stage: snapshot/migration, bulk maintenance, consolidation. Cause:
unknown. The alphabetical ordering and 36-second span made "a script
iterated a sorted list" `logically_established`; what the script did
was not yet examined.

## What the diffs established

**The script appended an identical README footer to 29 repositories
in 37 seconds** (`logically_established`). The first count said 21
because it only saw repos whose last commit was the bulk touch; 8
more received the same commit with later work on top. Full sequence:
2026-11-03T20:59:53→21:00:30-05:00, strict alphabetical order, one
commit per repo, identical message, identical diff.

Every commit: message `Link the profile and thank the reader`, author
and committer `1243353366`, offset `-05:00`, diff `README.md +4/-0`,
added lines identical in all 29:

```text
(blank)
---
(blank)
Thanks for reading. More of my work: [github.com/1243353366](https://github.com/1243353366).
```

Classification: **metadata/docs footer append** — not formatting, not
agent config, not feature work, not snapshot import. No code file
changed in any of the 29 (`directly_present`).

| Author time (-05:00) | Repo | Commit | Diff |
|---|---|---|---|
| 2026-11-03T20:59:53-05:00 | aadi-digital-lab | `c46fea5` | README.md +4/-0 |
| 2026-11-03T20:59:54-05:00 | boring-security-hardening | `ab52931` | README.md +4/-0 |
| 2026-11-03T20:59:55-05:00 | c2-sinkhole-simulator | `59bd83f` | README.md +4/-0 |
| 2026-11-03T20:59:56-05:00 | c2-sinkhole-simulator-fork | `d61b184` | README.md +4/-0 |
| 2026-11-03T20:59:58-05:00 | charm-persuasion-advancement-framework | `0b42d50` | README.md +4/-0 |
| 2026-11-03T20:59:59-05:00 | cloudsentry | `d385fd0` | README.md +4/-0 |
| 2026-11-03T21:00:00-05:00 | cognitive-stylometry-lab | `46d723e` | README.md +4/-0 |
| 2026-11-03T21:00:01-05:00 | creator-marketing-platform | `3376f4f` | README.md +4/-0 |
| 2026-11-03T21:00:03-05:00 | fine-print-intelligence | `960ff4e` | README.md +4/-0 |
| 2026-11-03T21:00:04-05:00 | fine-print-intelligence-build | `8a47a72` | README.md +4/-0 |
| 2026-11-03T21:00:05-05:00 | fineprint-sherpa | `cb8fbef` | README.md +4/-0 |
| 2026-11-03T21:00:06-05:00 | flockwatch | `6fbdcea` | README.md +4/-0 |
| 2026-11-03T21:00:08-05:00 | flockwatch-compass | `4e140b9` | README.md +4/-0 |
| 2026-11-03T21:00:09-05:00 | incentive-dependency-leverage-framework | `91eac4a` | README.md +4/-0 |
| 2026-11-03T21:00:11-05:00 | legal-rule-gap-analyzer | `cf5e005` | README.md +4/-0 |
| 2026-11-03T21:00:12-05:00 | malicious-compliance-prevention | `f744e39` | README.md +4/-0 |
| 2026-11-03T21:00:13-05:00 | malware-gragh | `07d9f44` | README.md +4/-0 |
| 2026-11-03T21:00:14-05:00 | orbital-fusion-console | `9f4fd61` | README.md +4/-0 |
| 2026-11-03T21:00:16-05:00 | phantom | `a805092` | README.md +4/-0 |
| 2026-11-03T21:00:17-05:00 | qvault-uefi-quarantine | `b2e78d7` | README.md +4/-0 |
| 2026-11-03T21:00:18-05:00 | reflexive-osint | `afedabe` | README.md +4/-0 |
| 2026-11-03T21:00:20-05:00 | sentinel-atlas | `5fcf417` | README.md +4/-0 |
| 2026-11-03T21:00:21-05:00 | sentinel-atlas-phone-risk | `bbcf54c` | README.md +4/-0 |
| 2026-11-03T21:00:23-05:00 | sentryvane | `6062aeb` | README.md +4/-0 |
| 2026-11-03T21:00:25-05:00 | superagent-architect | `ef1be9d` | README.md +4/-0 |
| 2026-11-03T21:00:26-05:00 | superagent-architect-current | `b9e88df` | README.md +4/-0 |
| 2026-11-03T21:00:27-05:00 | uav-safe-sim | `aadbec6` | README.md +4/-0 |
| 2026-11-03T21:00:28-05:00 | uav-safe-sim-v2 | `7f2a54b` | README.md +4/-0 |
| 2026-11-03T21:00:30-05:00 | uav-sim-dashboard | `4971f2f` | README.md +4/-0 |

Repos existing before Nov 3 with no footer commit found in public
history: empty/no-README repos, metadata-only inaccessible repos, and
`nullwitness` (created that day). Why those were excluded is
`insufficient_or_contradictory` — ordinary explanations first: private
at run time, no README to append to, or not on the script's list.
Absence of a footer is evidence only where a footer was due, and due
is exactly what we cannot establish for the excluded set.

## Hypothesis test: agent / language / location

The account owner's hypothesis, unconfirmed going in: probably the
agent changed, the language changed, and where he was physically
holding his phone changed. Each component tested separately; a
hypothesis with three moving parts does not get one verdict.

| Component | Result | Label |
|---|---|---|
| Agent changed | Weakened as a Nov 3 event; supported as a wider Oct 23–Nov 6 transition | `directly_present` overlap; single-switch reading weakened |
| Language changed | Weakened as a Nov 3 event; shift brackets Nov 3 | `logically_established` from timestamps |
| Physical location changed | Insufficient; offset evidence only | `insufficient_or_contradictory` |

### 1. Agent changed — weakened for Nov 3 itself

- The script commits carry the account identity at `-05:00`, unlike
  the `+00:00` sandbox-style identities around them (`Superagent`,
  `aadi shankar`, `Manus`, review bots). Consistent with a local
  machine/script using local git config, not a UTC agent sandbox
  (`plausible_explanation`; a script can set any identity/offset, so
  this does not establish who or what ran it).
- Agent identities overlap rather than switching cleanly on Nov 3
  (`directly_present`, deduplicated commits across the 30 cloned
  repos): `Manus` Sep 18–19 only; `Superagent` starts Oct 23 and
  continues Nov 4; lowercase `aadi shankar` at `+00:00` surges
  Nov 1–2 (85 commits) and ends Nov 6; Nov 3 daytime itself mixes
  `Superagent` (29) and account-identity commits (41, including the
  29 script commits).
- A multi-agent transition period Oct 23–Nov 6 is
  `directly_present`; a single agent switch *on* Nov 3 is weakened —
  the evening script looks local, and both neighbouring agent
  identities appear on both sides of it. Competing explanation:
  identities are config labels, not necessarily distinct agents.
  Falsifier: per-commit provenance showing a single producing system.

### 2. Language changed — weakened as a Nov 3 event

- The script's own language is one plain imperative sentence repeated
  29 times; no style shift is measurable inside it
  (`directly_present`).
- The distinctive lowercase, poetic commit-message voice
  (`aadi shankar`, `+00:00`: e.g. "a dead page, a temporal dead zone,
  and the test that should have existed", Nov 4) already dominates
  Nov 1–2, before the script, and continues Nov 4–6 after it. The
  language shift brackets Nov 3 rather than occurring at it
  (`logically_established` from timestamps).
- Ordinary explanation first: different agent/tool defaults produce
  different commit-message genres. Message style attributes to the
  producing system, not a person. No trait inference — the Carey et
  al. (2015) guardrail from `docs/github-archaeology.md` applies here
  exactly as it does in tool output.

### 3. Physical location changed — insufficient

- Script commits: author and committer offset `-05:00` in all 29
  (`directly_present`). That matches US Eastern standard time after
  the Nov 1 DST transition, and matches the account's other
  local-offset commits (`-04:00` before DST, `-05:00` after).
- Neighbouring agent commits are mostly `+00:00`, which indicates
  sandbox clock configuration, not geography.
- Git offsets record configured timezone, not physical location. A
  phone or laptop can carry any offset anywhere, and a device can
  travel with unchanged config. Physical location change is
  `insufficient_or_contradictory` from git data alone — neither
  supported nor weakened. Do not infer location beyond offset
  evidence. Falsifier would be independent location evidence, which
  is not in git data and was not sought.

## Findings register

| ID | Label | Claim | Competing explanation | Falsifier |
|---|---|---|---|---|
| N01 | `logically_established` | 29 repos received identical README footer append 2026-11-03T20:59:53–21:00:30-05:00, alphabetical, `README.md +4/-0` each | Hosted bulk-edit tool rather than local script | A repo in sequence with different diff/message |
| N02 | `directly_present` | No code files changed; metadata/docs footer, not formatting/agent-config/feature/snapshot | — | Non-README file in any of 29 diffs |
| N03 | `plausible_explanation` | Script identity/offset (account name, `-05:00`) consistent with local git config vs `+00:00` agent sandboxes | Identity/offset configured by script or hosted tool | Tool logs showing hosted execution |
| N04 | `directly_present` | Agent identities overlap Oct 23–Nov 6; no clean Nov 3 switch | Identities are config labels, not distinct agents | Per-commit provenance showing single system |
| N05 | `logically_established` | Lowercase poetic commit-message genre brackets Nov 3 (dominant Nov 1–2 and Nov 4–6); language shift is not a Nov 3 event | Genre follows producing tool defaults | Message corpus showing genre begins Nov 3 evening |
| N06 | `insufficient_or_contradictory` | Physical location change cannot be established from git offsets; `-05:00` matches Eastern standard after DST and prior local-offset pattern | Device travelled with unchanged timezone config; offset set manually | Independent location evidence (not in git data) |
| N07 | `insufficient_or_contradictory` | Exclusion of `nullwitness`/empty/no-README/metadata-only repos unexplained | Private at run time; no README; not on script list | Script source or run list |

## What this discriminates

- Purpose of the bulk touch is established as profile-link footer
  distribution, replacing snapshot/migration/maintenance hypotheses
  for these 29 commits (`logically_established`). The earlier
  hypotheses were not wrong to hold; they were wrong to keep after
  the diffs were read.
- The Nov 5–6 tail remains a different cadence: `aadi shankar`
  `+00:00` cleanup/feature commits, hours apart, non-alphabetical —
  separate activity, plausibly the UTC agent environment finishing
  work (`plausible_explanation`).
- The initial 21-repo count was a coverage artifact of looking at
  last commits only. Absence in a summary view is not absence in
  history — the same negative-space error Lacuna's gap detector is
  built to label rather than commit.

## Self-attack

- Identical diffs could result from a hosted bulk-edit tool rather
  than a local script; identity and offset can be configured. The
  alphabetical 37-second sequence establishes automation iterating a
  sorted list, not the tool, operator, or device.
- Agent-identity overlap could be one system wearing several config
  labels. The transition reading survives either way; the
  multi-agent reading does not, and is labelled accordingly.
- Commit-message genre is a metadata surface, multi-author, below
  any stylometric sample floor for person attribution. It is used
  here only to date a genre bracket, not to characterize a writer.
- Author dates are not push dates. A script could have committed
  locally and pushed later; the 37-second author-time sequence
  establishes commit creation order, not publication order. No
  push-event data was examined.
- The excluded-repo set might contain the discriminating evidence
  (e.g. a repo created mid-run). It is also exactly the set public
  data cannot see. Coverage cap applies to every account-level claim
  above.

## Limitations

- 30 repos cloned for this pass; 7 metadata-only repos from the
  snapshot could not be checked for footer commits.
- Commit counts deduplicated by SHA across cloned repos;
  shared-history families (evolution-by-copy) undercount per-repo
  activity.
- Metadata/commit-message genre only; no content stylometry, no
  person attribution.
- This is one account, one evening, one script. It validates the
  method on a case where ground truth was recoverable from diffs;
  it is not a benchmark and does not calibrate detector rates.
