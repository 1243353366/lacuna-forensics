# Epistemology

Lacuna labels every conclusion. The label is the product.

| Label | Meaning | Example |
|---|---|---|
| `directly_present` | In the evidence as supplied | "205 records supplied from 3 sources" |
| `logically_established` | Follows by arithmetic/logic from supplied records | "seq jumps 51 -> 55; 3 records absent from the evidence as supplied" |
| `plausible_explanation` | Consistent with evidence, not established | "a retention window overlaps the period this gap was due" (cause label); "single-source sequential states are a lifecycle progression" |
| `insufficient_or_contradictory` | Evidence conflicts or cannot decide | "event reported committed and rolled back; at most one description is complete" |

Rules:
- Suspicious != explainable != provable. A gap is established as an
  absence; its cause is not established by the gap.
- Absence is evidence only where a record was due: a contiguous sequence,
  a stated heartbeat interval, an expected counterpart. No expectation,
  no inference.
- Ordinary explanations are listed first, always. Deliberate deletion is
  listed last and never selected by the engine.
- Confidence is qualitative tiers (`established`, `strong`, `moderate`,
  `weak`, `insufficient`) with reasons. Numbers appear only where
  measured on synthetic data, with method published.
- Every conclusion lists what would falsify it.
- `plausible_explanation` is used in exactly two places: the *cause*
  label of an explainable absence (the absence itself remains
  `logically_established`; its cause is only plausible), and
  lifecycle-progression conclusions. It is never the label of a gap or
  contradiction finding itself.
- The self-attack pass attacks each conclusion and applies real
  downgrades: `plausible_explanation` at weak/insufficient tier or with
  no cited evidence becomes `insufficient_or_contradictory`, with the
  original label preserved. Surviving self-attack is not a verdict
  about any person.
- Explainable-window semantics: a window explains an absence iff it
  overlaps the open interval between the bounding records. Covering
  only the next record does not explain the missing middle.
- Leading/trailing absence is undetectable and never inferred.
- `verdict` is always `null`. No guilt, no lie detection, no intent.
