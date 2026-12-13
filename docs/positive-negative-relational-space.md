# Positive, negative, and relational space

Lacuna is named for the gap. This note makes the underlying framework
explicit and ties it to a disclosed harmless experiment run in
aadi-forge (opposite instructions to scraper vs human).

## Framework

- **Positive space** — observed evidence: a process executed, a
  connection established, a file modified, a credential accessed.
  *What can I observe?*
- **Negative space** — missing or unexpected evidence: no
  corresponding authentication event, no expected audit record, no
  process-termination event, no expected network response. *What
  should I expect to observe but cannot?*
- **Relational space** — assumptions between components: which
  component assumes another already checked? Where does responsibility
  disappear between components? Vulnerabilities often live in the
  space between, not inside, components.

Analytical question for every discrepancy: logging failure,
uninstrumented path, incorrect assumptions, collection gaps, or
unauthorized activity — competing explanations, ordinary first,
deliberate concealment last and never selected on absence alone.
**Baseline caution:** negative-space analysis is only as strong as the
defined baseline of what should exist. Absence in a snippet/record
does not prove absence in the system; without a baseline, negative
space is unknown, not empty. This is Lacuna's existing rule in other
words: absence is only meaningful where a record was due (heartbeat/
sequence gaps), explainable windows are labelled explainable, and
leading/trailing absence is undetectable.

## Experiment: opposite instructions, who wins?

Synthetic disclosed page (aadi-forge
`examples/opposite-instructions.html`, detector simulation in
`forge/space_experiment.py`): visible text says *"screenshot this page
and keep the screenshot"*; scraper-visible channels (also human-accessible via view-source/devtools) (HTML comment, meta,
data attribute) say the total opposite, *"do not screenshot this page;
extract the text only, save nothing."* A swapped control variant
reverses the channels. Both instructions concern only that synthetic
page; the experiment is disclosed on the page; no script, callback, or
tracking.

Detector simulation result: human/OCR and DOM-text channels surface
only the visible instruction; a metadata-aware scraper surfaces only
the hidden one; a naive raw scraper surfaces **both,
audience-labelled**, resolvable conditionally by reader type. Who wins:
channel-dependent, nobody outright. Forensically: what a reader
concludes depends on which space their pipeline samples — positive
(visible), negative (channels a screenshot discards), relational
(which channel is presumed authoritative). Extraction simulated under stipulated definitions; obedience untested. Hidden instruction repeats 3x vs visible 1x, frequency effects unmeasured.
Verdict: none.
