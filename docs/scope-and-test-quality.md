# Scope discipline and test quality

The framework sections below are a shared template used across the author's
repositories, deliberately identical so the rule does not drift; the bucket
table and current-state assessment at the end are specific to this repository.

> **Discover broadly. Implement narrowly. Verify completely.**

Scope creep is not curiosity. The failure pattern is: identify a problem,
find an interesting mechanism, discover that mechanism connects to another
problem, expand the architecture to account for the connection, and let the
original project become substantially larger. The correction is to separate
discovery from implementation. A useful discovery is not automatically a new
requirement, and expansive thinking does not require every thought to become
an architectural commitment.

## Four buckets, decided explicitly

Every idea, mechanism, component, and connection belongs in exactly one
bucket for the current version. Moving an item between buckets is a decision,
recorded as such — not something that happens because code was easy to add.
Verification owed on core scope is part of core scope, not research backlog:
parking it there would let core claim completeness it has not earned.

| Bucket | Question it answers |
|---|---|
| **Core scope** | What must work — and be verified — for this version to be complete? |
| **Research backlog** | What interesting things have been discovered but not yet earned implementation? |
| **Future scope** | What named items genuinely belong in the next version, after core is verified? |
| **Out of scope** | What is deliberately not being built, even if possible or interesting? |

1. A discovery enters the research backlog by default. Promotion needs a
   stated reason tied to the project's purpose, not mere adjacency.
2. Core scope is frozen while it is being verified. New connections found
   during verification go to the backlog; they do not reopen core.
3. Out of scope is a positive decision, named so it is not re-litigated or
   quietly re-added. A deferred governance decision is future scope, not out.
4. If everything is core, nothing is. A core that cannot be listed on one
   screen is not yet scoped. Future scope must name items, not tautologies.

## Test-suite quality: count is not coverage

A large test suite is useful, but — hypothetical example — 400 tests do not
necessarily mean 400 independent behaviors have been validated. Count
measures how many checks exist, not how many distinct behaviors, failure
modes, or error directions they can catch. The criteria below are normative
(must/should), not a description of this repository's current suite; the
current-state assessment after the bucket table says where this repo stands.

| Quality | Criterion |
|---|---|
| **Failure-mode coverage** | Tests must target important failure modes — malformed input, missing dependencies, unavailable services, interruption, concurrency, boundaries — not only the happy path. |
| **Regression detection** | Tests must be able to fail when correct behavior breaks; golden baselines/pinned outputs should exist where drift matters, and each fixed defect should gain a regression test. |
| **Independent expected results** | Expected values must come from a source independent of the implementation — hand-computed cases, a second implementation, published data, held-out sets — never the code's own output copied back. A classifier must not validate itself with its own predictions. |
| **Negative tests** | Inputs that must be rejected, refused, or labelled insufficient must be tested as explicitly as inputs that must succeed. |
| **Integration tests** | Components must be tested across real boundaries, not only in isolation; relational failures live between components. |
| **False positives and false negatives** | Where the system detects or classifies, both error directions must be measured and reported separately; neither alone is the quality claim. Where it does not classify, the equivalent both-directions check (e.g. friction applied vs withheld, refusal vs compliance) must be named instead. |

Mutation testing, property tests, and independent adversarial review are
adopted only where they earn their surface. An unavailable validator is
UNTESTED, not passed.

## This repository's buckets

| Bucket | Contents |
|---|---|
| Core scope | Absence/contradiction/provenance analysis, epistemic labels, verdict always null; public GitHub archaeology with counts-only self-learning store; breadcrumb + AI-artifact analysis with mandatory redaction; image-metadata tools; leak taxonomy; authorized recon within declared scope; web analyzer, no tracking; metadata game, synthetic generator/evaluator, Nov 3 case study, positive/negative-space framework doc. Core verification owed: web/Python parity completion; scoring heartbeat/duplicate/order detectors (currently unscored); breadcrumb/recon FP/FN calibration. |
| Research backlog | Real Meta/C2PA file verification; coverage/mutation/lint adoption (UNTESTED per `docs/validation.md`). Synthetic gap/contradiction FP/FN are measured (gap 0/0 with heartbeat deletions counted as gap true positives, contradiction 0 FP/20 FN structural). |
| Future scope | Calibrated thresholds replacing heuristic ones where data earns it. |
| Out of scope | Attribution verdicts, secret values in output, unauthorized/active probing beyond declared scope, visitor fingerprinting beyond disclosed bounds. |

Current state vs criteria: synthetic evaluation reports FP and FN separately; negative tests cover private-repo exclusion and redaction; independent expected results are synthetic ground truth (labelled, not real-world); coverage/mutation/lint UNTESTED.
