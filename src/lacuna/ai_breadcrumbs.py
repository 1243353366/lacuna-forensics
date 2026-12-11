"""AI breadcrumb analyzer: generation-process artifacts, not authorship.

Separate from attribution/intent analysis (``breadcrumbs.py``) and from
any authorship question. This module catalogues artifacts that assisted
or automated generation *can* leave behind -- conversational residue,
placeholder data, boilerplate, unresolved references -- alongside
helpful artifacts (provenance records, explicit limitations) and
forensic artifacts (generated-file headers). Every one of these also
has ordinary human causes: verbose humans, templates, formatters,
linters, non-AI code generators, team conventions. Presence of a
pattern is ``directly_present``; what it means is at most
``plausible_explanation``. No authorship verdict is issued and no
authorship score or probability is computed, under any name.

Two scores, never collapsed:

- ``nuisance_score`` -- how much the artifact burdens a reader or
  maintainer (0 none .. 3 high, ordinal rubric per pattern type).
- ``forensic_value`` -- how much the artifact helps reconstruct how
  the work was produced (0 none .. 3 high, same ordinal style).

They answer different questions, so they are reported side by side and
never summed, averaged, or otherwise combined into one number.
``frequency`` and ``scope`` are separate fields for the same reason:
the scores describe the pattern type, not the size of this instance.

Stylistic evidence is never promoted to provenance evidence. A finding
whose ``evidence_class`` is ``stylistic`` keeps
``provenance_evidence: False`` even when corroboration is supplied;
corroboration is recorded in its own field and only changes the label
to ``stylistic_corroborated_not_provenance``. Only provenance-class
patterns (generated-file headers, provenance records, explicit
uncertainty statements) carry ``provenance_evidence: True``, and even
those prove only that a record is present, not that it is true.

Redaction follows ``breadcrumbs.py``: suspected secret values are
never emitted, including from artifact metadata (id/location/
corroboration) and from identifier examples. Matched raw lines are
never emitted at all; findings carry pattern type, counts, line
numbers, and capped identifier examples only.

Human Artifact Taxonomy layer: every finding also carries a
``taxonomy_class`` -- ``accidental_disclosure`` (incl. dangerous
secret-like artifacts, flagged with ``dangerous`` + ``risk_severity``,
values redacted only), ``behavioral`` (process patterns, explicitly
not identity), ``deliberate_provenance`` (low-key clever/helpful
records: decision comments, regression tests, schemas, stated
assumptions, reproducible metadata -- ``helpful_boost``), or
``personality`` (humor/voice residue). Each class has a labelled
``reliability_rating`` for interpretation, and each finding separates
``establishes`` from ``suggests``, ``security_privacy_risk`` from
``maintenance_provenance_value``. The trap, stated everywhere:
personality != identity, pattern != proof. The report closes with
``recommendations``: good breadcrumbs made intentional.
"""
from __future__ import annotations

import bisect
import builtins
import re
from collections import Counter, defaultdict

from .breadcrumbs import (_candidate_patterns, _redact_metadata,
                          _scrub_credential_tokens, _secret_values)

GUARDRAIL = (
    "No authorship verdict and no identity attribution. These "
    "patterns describe artifacts, not a person or a process: no "
    "intent claim, no attribution claim. Personality is not "
    "identity (personality != identity); pattern is not proof "
    "(pattern != proof). Behavioral patterns describe process, "
    "explicitly not identity. Presence is directly_present; meaning "
    "is at most plausible_explanation. nuisance_score, "
    "forensic_value, risk_severity, reliability_rating, and "
    "maintenance_provenance_value are separate fields and are never "
    "combined; reliability rates how reliably an artifact class "
    "supports interpretation, not authorship. Stylistic evidence "
    "is not provenance evidence. Suspected secret values are "
    "redacted and raw matched lines are never emitted."
)
MAX_ARTIFACTS = 5000
MAX_TEXT = 200_000
MAX_TOTAL_CHARS = 20_000_000
MAX_FINDINGS = 2000
MAX_LINE = 2000          # chars scanned per line (bounds regex work)
MAX_EXAMPLES = 10
MAX_LINES_LISTED = 20

CATEGORIES = ("helpful", "nuisance", "forensic")

# pattern_type -> (category, nuisance 0-3, forensic 0-3, evidence_class,
#                  observed_pattern, limitations)
# evidence_class: stylistic | structural | residue | provenance
# Only "provenance" may carry provenance_evidence=True.
PATTERN_INFO = {
    "unresolved_reference": (
        "nuisance", 3, 2, "structural",
        "import/call references a name not defined in the supplied "
        "local modules (unresolved reference, not proof of invention)",
        "Only supplied artifacts are checked; installed packages, "
        "dynamic imports, generated code, and incomplete snapshots "
        "all produce unresolved references innocently."),
    "excessive_defensive_programming": (
        "nuisance", 2, 1, "stylistic",
        "dense defensive checks (try/except, isinstance/None guards, "
        "asserts) relative to artifact size",
        "Safety-critical, boundary, and library code is defensive on "
        "purpose; density alone says nothing about origin."),
    "overengineering_signal": (
        "nuisance", 2, 1, "stylistic",
        "abstraction machinery (factories, managers, abstract bases, "
        "wrappers) beyond what the visible code uses",
        "Frameworks, plugins, and planned extension points need "
        "abstraction; unused-looking layers may be used elsewhere."),
    "generic_comment_or_docstring": (
        "nuisance", 1, 1, "stylistic",
        "comments/docstrings that restate the code generically "
        "instead of adding information",
        "Teaching code, style guides, and linters that require "
        "docstrings produce generic comments from humans too."),
    "repetitive_naming": (
        "nuisance", 1, 1, "stylistic",
        "repetitive identifier stems or numbered names "
        "(data1/data2, result_value, temp_item...)",
        "Generated tables, test matrices, and quick scripts use "
        "numbered names without any assistance."),
    "boilerplate_repetition": (
        "nuisance", 2, 1, "structural",
        "the same substantive line repeated many times in one artifact",
        "Configuration, fixtures, migrations, and table-driven code "
        "repeat lines by design."),
    "todo_placeholder": (
        "nuisance", 2, 1, "residue",
        "TODO/FIXME/placeholder markers or not-implemented stubs",
        "TODOs are normal engineering bookkeeping; a stub may be a "
        "deliberate interface."),
    "weak_test_assertions": (
        "nuisance", 3, 1, "structural",
        "tests asserting trivialities (assert True, 1 == 1) or test "
        "functions with no assertion at all",
        "Smoke tests and scaffolding are legitimate stages; a weak "
        "test may guard importability only."),
    "inconsistent_conventions": (
        "nuisance", 2, 1, "stylistic",
        "mixed naming/indentation conventions within one artifact",
        "Multi-author files, vendored code, and migrations mix "
        "conventions without any generation step."),
    "dead_code_signal": (
        "nuisance", 2, 1, "structural",
        "disabled branches, unreachable code after return, or "
        "imports never used in the artifact",
        "Feature flags, platform branches, and re-exported imports "
        "look dead from one artifact."),
    "generic_error_message": (
        "nuisance", 2, 1, "stylistic",
        "generic error text ('something went wrong', bare 'Error') "
        "with no diagnostic detail",
        "User-facing errors are often deliberately generic for "
        "security or UX reasons."),
    "uniform_structure": (
        "nuisance", 1, 1, "stylistic",
        "many functions/sections of near-identical length and shape",
        "Formatters, templates, CRUD resources, and disciplined "
        "humans produce uniform structure."),
    "conversational_residue": (
        "nuisance", 2, 2, "residue",
        "chat-assistant phrasing left in the artifact "
        "('Certainly!', 'Here is the implementation', ...)",
        "Quoted examples, documentation about assistants, and "
        "deliberate jokes contain the same phrases."),
    "prompt_instruction_residue": (
        "nuisance", 2, 2, "residue",
        "prompt/instruction text left in the artifact "
        "('your task is to', system/instruction markers, ...)",
        "Prompt-engineering code and eval fixtures legitimately "
        "contain instruction text."),
    "placeholder_synthetic_data": (
        "nuisance", 2, 1, "residue",
        "placeholder/synthetic data (foo/bar, example.com, lorem "
        "ipsum, dummy/sample values)",
        "Fixtures, examples, and redacted documentation use "
        "placeholder data on purpose."),
    "dependency_sprawl_signal": (
        "nuisance", 2, 1, "structural",
        "very many distinct imported/declared dependencies for one "
        "artifact",
        "Integration/glue modules and monorepos import widely; "
        "count alone does not show any dependency is unjustified."),
    "generated_file_header": (
        "forensic", 0, 3, "provenance",
        "generated-file header ('@generated', 'do not edit', "
        "'auto-generated', ...)",
        "The header proves a claim of generation is present, not "
        "which tool made it or whether the claim is still true "
        "after hand edits."),
    "provenance_record": (
        "helpful", 0, 3, "provenance",
        "provenance record present (hash, ADR/review/CI reference, "
        "reviewed-by or change reference)",
        "A record's presence is established; its truth is not. A "
        "hash of a lie is a well-preserved lie."),
    "explicit_uncertainty": (
        "helpful", 0, 2, "provenance",
        "explicit uncertainty/limitations statement present "
        "('limitations:', 'not verified', 'UNTESTED', ...)",
        "Boilerplate limitation text can be copied without the "
        "checking it describes."),
    "dangerous_disclosure": (
        "nuisance", 3, 2, "residue",
        "dangerous artifact present: secret-like assignment, bearer "
        "token, private-key marker, internal hostname, or home/build "
        "path with username (values redacted, never emitted)",
        "Fixture, example, decoy, and already-rotated values look "
        "identical to live ones in text; treat as sensitive until "
        "a human checks, and rotate anything real."),
    "personality_residue": (
        "forensic", 0, 1, "stylistic",
        "humor/voice marker present (joke names, 'here be dragons', "
        "'works on my machine', frustration/apology comments, ...)",
        "Humor is copied, quoted, templated, and performed; voice "
        "markers describe the artifact's tone, never who wrote it."),
    "decision_comment": (
        "helpful", 0, 2, "provenance",
        "decision comment present: a why/tradeoff/chosen-because "
        "record, not just a what comment",
        "A stated reason may be post-hoc or copied; presence of "
        "the record is established, its accuracy is not."),
    "regression_test_record": (
        "helpful", 0, 2, "provenance",
        "regression-test record present (regression-labelled test "
        "or comment tying a test to a past defect)",
        "A label does not prove the test fails on the old code; "
        "that requires running it against the defect."),
    "schema_record": (
        "helpful", 0, 2, "provenance",
        "schema record present ($schema, schema_version, CREATE "
        "TABLE, or named schema definition)",
        "A schema's presence does not prove data conforms to it "
        "or that it is the current version."),
    "reproducible_metadata": (
        "helpful", 0, 2, "provenance",
        "reproducible metadata present (seed, pinned version, "
        "lockfile/environment record, reproducibility note)",
        "Metadata can drift from the environment that actually "
        "ran; reproduction still has to be attempted."),
}

# Human Artifact Taxonomy layer. pattern -> (taxonomy_class,
# reliability_tier, risk_severity, maintenance_provenance_value,
# establishes, suggests)
# Classes: accidental_disclosure | behavioral | deliberate_provenance
# | personality. Reliability rates how reliably the artifact class
# supports *interpretation* (presence/meaning), never authorship.
# Behavioral = process patterns, explicitly not identity.
# Personality = voice residue, explicitly not identity.
TAXONOMY_CLASSES = ("accidental_disclosure", "behavioral",
                    "deliberate_provenance", "personality")
_RELIABILITY_BASIS = {
    "accidental_disclosure": "presence of the disclosed-looking "
        "artifact is directly observable; whether it is live, "
        "fixture, or decoy is not established by the text",
    "behavioral": "process shape is observable, but many processes "
        "(human, template, formatter, assisted) produce the same "
        "shape; supports process questions, not identity",
    "deliberate_provenance": "a record was deliberately left and is "
        "present; its truth still needs checking against history",
    "personality": "tone/humor is observable in the artifact; "
        "voice is copyable and performable, so it supports no "
        "identity reading at all",
}
TAXONOMY = {
    "unresolved_reference": ("behavioral", "low", "low", 0,
        "a referenced name is not defined in the supplied artifacts",
        "the reference may have been invented, or the definition "
        "simply was not supplied"),
    "excessive_defensive_programming": ("behavioral", "low", "none", 1,
        "defensive checks are dense in this artifact",
        "the production process favoured guarding over trusting "
        "inputs, for reasons unknown"),
    "overengineering_signal": ("behavioral", "low", "none", 0,
        "abstraction machinery is present",
        "more structure was built than the visible use requires"),
    "generic_comment_or_docstring": ("behavioral", "low", "none", 0,
        "comments restate code generically",
        "commenting was done for coverage or habit, not for a reader"),
    "repetitive_naming": ("behavioral", "low", "none", 0,
        "identifier stems repeat or are numbered",
        "naming was templated, hurried, or generated in bulk"),
    "boilerplate_repetition": ("behavioral", "low", "none", 0,
        "substantive lines repeat in this artifact",
        "copy-paste, templating, or table-driven design was used"),
    "todo_placeholder": ("behavioral", "low", "low", 1,
        "unfinished-work markers are present",
        "work was left incomplete or deliberately deferred"),
    "weak_test_assertions": ("behavioral", "low", "medium", 0,
        "tests assert trivialities or nothing",
        "test coverage may be scaffolding rather than verification"),
    "inconsistent_conventions": ("behavioral", "low", "none", 0,
        "conventions are mixed within the artifact",
        "multiple hands, tools, or eras touched the artifact"),
    "dead_code_signal": ("behavioral", "low", "low", 0,
        "disabled/unused code signals are present",
        "code was abandoned, flagged off, or kept for reference"),
    "generic_error_message": ("behavioral", "low", "low", 0,
        "error text carries no diagnostic detail",
        "errors were written for appearance or deliberately "
        "sanitised for users"),
    "uniform_structure": ("behavioral", "low", "none", 1,
        "functions/sections share near-identical shape",
        "a template, formatter, or disciplined routine shaped them"),
    "conversational_residue": ("accidental_disclosure", "medium",
        "low", 0,
        "chat-style phrasing is present in the artifact",
        "text was pasted from a conversation or imitates one"),
    "prompt_instruction_residue": ("accidental_disclosure", "medium",
        "medium", 0,
        "instruction/prompt text is present in the artifact",
        "instructions leaked into the output, or the artifact is "
        "about prompting itself"),
    "placeholder_synthetic_data": ("accidental_disclosure", "low",
        "low", 0,
        "placeholder/synthetic values are present",
        "real data was never substituted, or examples are intended"),
    "dependency_sprawl_signal": ("behavioral", "low", "medium", 0,
        "many distinct dependencies are referenced",
        "dependencies were added without consolidation, or this "
        "is a glue/integration artifact"),
    "generated_file_header": ("deliberate_provenance", "medium",
        "none", 2,
        "a generation claim is recorded in the file",
        "a tool produced the file and hand edits may be lost on "
        "regeneration"),
    "provenance_record": ("deliberate_provenance", "medium", "none", 3,
        "a provenance record (hash/ADR/review/CI reference) is present",
        "the production process kept records a later reader can check"),
    "explicit_uncertainty": ("deliberate_provenance", "medium",
        "none", 3,
        "uncertainty/limitations are stated in the artifact",
        "the author knew and disclosed the limits of the work"),
    "dangerous_disclosure": ("accidental_disclosure", "high",
        "high", 0,
        "a secret-like/internal artifact is present (value redacted)",
        "something sensitive may have leaked; liveness is unknown "
        "and must be checked by a human, not from this report"),
    "personality_residue": ("personality", "low", "none", 1,
        "humor/voice markers are present in the artifact",
        "the artifact has a human-sounding voice; that suggests "
        "tone only, never identity"),
    "decision_comment": ("deliberate_provenance", "medium", "none", 3,
        "a why/tradeoff decision record is present",
        "a future maintainer can reconstruct the reasoning"),
    "regression_test_record": ("deliberate_provenance", "medium",
        "none", 3,
        "a regression-labelled test/record is present",
        "a past defect was pinned so it cannot silently return"),
    "schema_record": ("deliberate_provenance", "medium", "none", 2,
        "a schema/version record is present",
        "data shape was made explicit and checkable"),
    "reproducible_metadata": ("deliberate_provenance", "medium",
        "none", 3,
        "seed/pin/environment metadata is present",
        "the work was set up to be reproduced by someone else"),
}
# Helpful-boost patterns: low-key clever artifacts that raise
# maintenance/provenance value. Boost is its own field, never merged
# into nuisance/forensic scores.
HELPFUL_BOOST = {p for p, t in TAXONOMY.items() if t[3] >= 2}

# Good breadcrumbs, made intentional: deliberate provenance records
# worth adding, reported whether present or absent in the scan.
RECOMMENDATIONS = [
    ("architecture_decision_record",
     "Add ADRs for consequential choices (context, decision, "
     "consequences), referenced from the code they govern.",
     ("provenance_record",)),
    ("decision_comments_why",
     "Write decision comments that record why/tradeoffs, not what "
     "the code already says.",
     ("decision_comment",)),
    ("regression_tests",
     "Pin every fixed defect with a regression-labelled test that "
     "fails on the old code.",
     ("regression_test_record",)),
    ("schemas",
     "Publish schemas with versions for data that crosses a "
     "boundary, and validate against them.",
     ("schema_record",)),
    ("stated_assumptions",
     "State assumptions, uncertainty, and limitations next to the "
     "work they bound (UNTESTED is a label, not a failure).",
     ("explicit_uncertainty",)),
    ("reproducible_metadata",
     "Record seeds, pinned versions, lockfiles, and environment "
     "so a stranger can reproduce the result.",
     ("reproducible_metadata",)),
    ("review_records",
     "Keep review/CI records (reviewed-by, PR/CI references, "
     "hashes) so handling can be checked later.",
     ("provenance_record", "generated_file_header")),
]

_ORDINARY = [
    "ordinary: human author writing verbosely, quickly, or to a "
    "style guide/template",
    "ordinary: formatter, linter, scaffolding, or non-AI code "
    "generator produced the shape",
    "ordinary: fixture, example, teaching code, or quoted text",
    "assisted generation left the artifact (one possibility among "
    "several, not established)",
    "deliberate imitation or planted artifact (false flag)",
]

_RX = {
    "defensive": re.compile(
        r"(\btry\s*:|\bexcept\b|\bisinstance\s*\(|\bassert\b|"
        r"is\s+None|is\s+not\s+None|if\s+not\s+\w+\s*:|"
        r"raise\s+(ValueError|TypeError)\b)"),
    "overengineering": re.compile(
        r"(\bclass\s+\w*(Factory|Manager|Abstract|Base|Wrapper|"
        r"Handler|Processor|Engine)\b|\bABC\b|\bProtocol\b|"
        r"\bmetaclass\b|dependency[_ ]injection|"
        r"\b(AbstractFactory|FactoryMethod|Singleton|Adapter|Facade)\b)"),
    "generic_comment": re.compile(
        r"(?i)(?:(#|//|/\*|\*)\s*(initialize|initialise|create|define|"
        r"set|get|return|check|handle|process|update|calculate)\s+"
        r"(the|a|an)\s+\w+|"
        r"\b(this (function|method|class|module) (is|does|"
        r"represents|handles|provides)|helper function|main function|"
        r"utility function|constructor for)\b)"),
    "todo": re.compile(
        r"\b(TODO|FIXME|XXX|HACK)\b|NotImplementedError|"
        r"(?i:\b(placeholder|implement (this )?later|coming soon|"
        r"stub implementation)\b)"),
    "weak_assert": re.compile(
        r"(?m)(assert\s+True\b|assertTrue\(\s*True\s*\)|"
        r"assertEqual\(\s*(\w+)\s*,\s*\2\s*\)|"
        r"expect\(\s*true\s*\)\.toBe\(\s*true\s*\)|"
        r"assert\s+1\s*==\s*1\b|self\.assertIsNotNone\([^)]*\)\s*$)"),
    "dead": re.compile(
        r"(\bif\s+False\s*:|\bwhile\s+False\s*:|if\s*\(\s*false\s*\)|"
        r"if\s+0\s*:)"),
    "generic_error": re.compile(
        r"(?i)(something went wrong|an error occurred|"
        r"raise\s+\w*Error\(\s*['\"](error|failed|invalid)['\"]\s*\)|"
        r"raise\s+Exception\(\s*['\"][^'\"]{0,20}['\"]\s*\)|"
        r"print\(\s*['\"]error['\"]\s*\))"),
    "conversational": re.compile(
        r"(?im)(^\s*(certainly|of course|sure thing|absolutely)[!,]|"
        r"here('s| is) (the|an|a) (implementation|code|solution|"
        r"updated|complete)|as an ai\b|i hope this helps|"
        r"let me know if you|feel free to (ask|modify)|"
        r"in this (response|answer),? i)"),
    "prompt_residue": re.compile(
        r"(?i)(your task is to|you are an? (ai|assistant|expert)\b|"
        r"system prompt|<system>|\[INST\]|as per your instructions|"
        r"following the instructions (above|provided)|"
        r"do not (mention|reveal) (these|the) instructions)"),
    "placeholder_data": re.compile(
        r"(?i)(\bfoo\b|\bbar\b|\bbaz\b|example\.com|john doe|"
        r"jane doe|lorem ipsum|\bdummy\b|sample[_ ]data|"
        r"test123|123 main st|your[_-]?(api[_-]?key|token|"
        r"username)[_-]?here|placeholder)"),
    "generated_header": re.compile(
        r"(?i)(@generated|auto[- ]?generated|generated by|"
        r"do not edit( this file)?|code generated|"
        r"this file was generated|machine[- ]generated)"),
    "provenance": re.compile(
        r"(?i)(\bsha256[:= ]\s*[0-9a-f]{16,}|\b[0-9a-f]{64}\b|"
        r"\bADR[- ]?\d+\b|reviewed[- ]by\s*:|"
        r"\b(PR|pull request|CI run|build)\s*#\d+|"
        r"see (commit|changeset)\s+[0-9a-f]{7,40}\b)"),
    "uncertainty": re.compile(
        r"(?i)(\blimitations?\s*:|not (yet )?(verified|tested|"
        r"validated)|\bUNTESTED\b|\buncertain\b|"
        r"known (issue|limitation)|assumption[s]?\s*:|"
        r"unverified)"),
    # Dangerous: capture group 1 is the sensitive value where one
    # exists. It is used only to scrub output, never emitted.
    "dangerous": re.compile(
        r"(?i)(?:\b(?:[\w-]*?(?:password|passwd|api[_-]?key|secret|"
        r"token|private[_-]?key)[\w-]*)\s*[:=]\s*"
        r"['\"]?([A-Za-z0-9][\w.~+/=-]{2,})"
        r"|\bBearer\s+([A-Za-z0-9][\w.~+/=-]{7,})"
        r"|\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b"
        r"|\b(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\."
        r"[A-Za-z0-9_-]{10,})\b"
        r"|(-----BEGIN [A-Z ]*PRIVATE KEY-----)"
        r"|\b([a-z0-9][a-z0-9-]*\.(?:internal|local|corp|lan|"
        r"intranet))\b"
        r"|(?:[A-Z]:\\Users\\|/home/|/Users/)([A-Za-z0-9._-]{2,})[/\\])"),
    "personality": re.compile(
        r"(?i)(here be dragons|works on my machine|"
        r"definitely_not_\w+|totally_not_\w+|not_a_password|"
        r"\b(lol|haha|heh)\b|do not touch|why is this still here|"
        r"i'?m sorry|temporary fix|seriously temporary|"
        r"magic (number|happens)|abandon hope|"
        r"this (is|was) a (hack|kludge)|dragons? ahead)"),
    "decision": re.compile(
        r"(?i)((#|//|/\*|\*)\s*(why|decision|tradeoff|trade-off|"
        r"rationale)\s*:|\b(we|i) chose\b|\bchosen because\b|"
        r"\bdecided (to|against)\b|\bADR[- ]?\d+\b)"),
    "regression": re.compile(
        r"(?i)(\bregression\b|def test_\w*regression\w*\s*\()"),
    "schema": re.compile(
        r"(?i)(\$schema\b|schema_version\b|CREATE TABLE\b|"
        r"\bjson schema\b|\bschema\s*[:=]\s*\{)"),
    "reproducible": re.compile(
        r"(?i)(\breproducib\w*\b|\bseed\s*[:=]\s*\d+|"
        r"\blockfile\b|pinned (version|to)\b|"
        r"\bpython\s*==\s*[\d.]+|environment\s*:\s*\w+)"),
}


def _dangerous_values(text):
    vals = set()
    for m in _RX["dangerous"].finditer(text or ""):
        for g in m.groups():
            if g and len(g) >= 3:
                vals.add(g)
    return vals
_DEF_RX = re.compile(r"^\s*(?:async\s+)?def\s+(\w+)\s*\(")
_CLASS_RX = re.compile(r"^\s*class\s+(\w+)\b")
_ASSIGN_RX = re.compile(r"^(\w+)\s*=[^=]")
_FROM_IMPORT_RX = re.compile(r"^\s*from\s+([\w.]+)\s+import\s+(.+)$")
_IMPORT_RX = re.compile(r"^\s*import\s+([\w., ]+)$")
_CALL_RX = re.compile(r"(?<![\w.])([A-Za-z_]\w*)\s*\(")
_ATTR_CALL_RX = re.compile(r"\b([A-Za-z_]\w*)\.([A-Za-z_]\w*)\s*\(")
_IDENT_RX = re.compile(r"\b([A-Za-z_]\w*)\b")
_BUILTINS = set(dir(builtins)) | {
    "if", "for", "while", "return", "print", "len", "range", "str",
    "int", "float", "list", "dict", "set", "tuple", "bool", "type",
    "super", "self", "cls", "True", "False", "None"}


def _stem(location):
    base = str(location or "").replace("\\", "/").rsplit("/", 1)[-1]
    return base.rsplit(".", 1)[0] if "." in base else base


def _is_python(location, kind):
    loc = str(location or "").lower()
    return loc.endswith(".py") or str(kind or "").lower() == "python"


def _definitions(text):
    names = set()
    for line in text.splitlines():
        for rx in (_DEF_RX, _CLASS_RX, _ASSIGN_RX):
            m = rx.match(line[:MAX_LINE])
            if m:
                names.add(m.group(1))
    return names


def _scrub(obj, secret_values):
    """Replace every suspected secret value in every emitted string."""
    if not secret_values:
        return obj
    ordered = sorted(secret_values, key=len, reverse=True)
    if isinstance(obj, str):
        for v in ordered:
            if v in obj:
                obj = obj.replace(v, "[redacted]")
        return obj
    if isinstance(obj, list):
        return [_scrub(x, secret_values) for x in obj]
    if isinstance(obj, dict):
        return {k: _scrub(v, secret_values) for k, v in obj.items()}
    return obj


def _evidence_label(evidence_class, corroboration):
    # Enforcement point: stylistic evidence is never relabelled as
    # provenance evidence, with or without corroboration. Corroboration
    # is recorded separately and changes only this label's suffix.
    if evidence_class == "provenance":
        return "provenance_record_present"
    if evidence_class == "stylistic":
        return ("stylistic_corroborated_not_provenance" if corroboration
                else "stylistic_only_not_provenance")
    return f"{evidence_class}_only_not_provenance"



# Necessary-condition triggers (casefolded substrings) gating each
# whole-text regex, same performance lesson as breadcrumbs.py:
# a pattern whose trigger is absent cannot match.
_LINE_PATTERNS = (
    ("generic_comment_or_docstring", "generic_comment",
     ("initialize", "initialise", "create", "define", "set ", "get ",
      "return", "check", "handle", "process", "update", "calculate",
      "this function", "this method", "this class", "this module",
      "helper function", "main function", "utility function",
      "constructor for")),
    ("todo_placeholder", "todo",
     ("todo", "fixme", "xxx", "hack", "notimplemented", "placeholder",
      "implement", "coming soon", "stub")),
    ("weak_test_assertions", "weak_assert", ("assert", "expect")),
    ("dead_code_signal", "dead", ("false", "if 0")),
    ("generic_error_message", "generic_error",
     ("error", "went wrong", "occurred", "exception", "failed",
      "invalid")),
    ("conversational_residue", "conversational",
     ("certainly", "of course", "sure thing", "absolutely", "here",
      "as an ai", "hope this helps", "let me know", "feel free",
      "in this response", "in this answer")),
    ("prompt_instruction_residue", "prompt_residue",
     ("task is to", "you are", "system", "[inst]", "instructions")),
    ("placeholder_synthetic_data", "placeholder_data",
     ("foo", "bar", "baz", "example.com", "doe", "lorem", "dummy",
      "sample", "test123", "main st", "here", "placeholder")),
    ("generated_file_header", "generated_header",
     ("generated", "do not edit")),
    ("provenance_record", "provenance",
     ("sha256", "adr", "reviewed", "pr #", "pull request", "ci run",
      "build #", "commit", "changeset")),
    ("explicit_uncertainty", "uncertainty",
     ("limitation", "verified", "tested", "validated", "untested",
      "uncertain", "known issue", "known limitation", "assumption",
      "unverified")),
    ("dangerous_disclosure", "dangerous",
     ("password", "passwd", "api", "secret", "token", "private",
      "bearer", "akia", "asia", "abia", "acca", "eyj", "begin",
      "internal", "local", "corp", "lan",
      "intranet", "/home/", "/users/", ":\\users\\")),
    ("personality_residue", "personality",
     ("dragon", "my machine", "definitely_not", "totally_not",
      "not_a_password", "lol", "haha", "heh", "do not touch",
      "why is this", "sorry", "temporary", "magic", "abandon",
      "hack", "kludge")),
    ("decision_comment", "decision",
     ("why", "decision", "tradeoff", "trade-off", "rationale",
      "chose", "chosen", "decided", "adr")),
    ("regression_test_record", "regression", ("regression",)),
    ("schema_record", "schema", ("schema", "create table")),
    ("reproducible_metadata", "reproducible",
     ("reproduc", "seed", "lockfile", "pinned", "python",
      "environment")),
)
_HEX64_RX = re.compile(r"\b[0-9a-f]{64}\b")

def _scan_artifact(text, location, kind, local_defs):
    """Return {pattern_type: {count, lines, examples}} for one artifact."""
    hits = defaultdict(lambda: {"count": 0, "lines": [], "examples": []})

    def add(pattern, lineno, n=1, example=None):
        h = hits[pattern]
        h["count"] += n
        if lineno and len(h["lines"]) < MAX_LINES_LISTED \
                and lineno not in h["lines"]:
            h["lines"].append(lineno)
        if example and len(h["examples"]) < MAX_EXAMPLES:
            example = str(example)[:80]
            if example not in h["examples"]:
                h["examples"].append(example)

    lines = text.splitlines()
    stripped = [ln.strip()[:MAX_LINE] for ln in lines]
    substantive = [s for s in stripped if len(s) >= 20]
    line_counts = Counter(substantive)
    repeated = {s: c for s, c in line_counts.items() if c >= 3}
    if repeated:
        add("boilerplate_repetition", None,
            n=sum(c - 1 for c in repeated.values()))

    idents = Counter(_IDENT_RX.findall(text))
    numbered = defaultdict(set)
    for name in idents:
        m = re.match(r"^([A-Za-z_]+?)(\d+)$", name)
        if m:
            numbered[m.group(1)].add(name)
        elif re.match(r"^(data|result|temp|value|item|output|input)"
                      r"(_\w+)?$", name):
            numbered[name.split("_")[0]].add(name)
    repetitive = [n for stem, names in numbered.items()
                  if len(names) >= 4 for n in sorted(names)]
    if repetitive:
        add("repetitive_naming", None, n=len(repetitive))
        for name in repetitive[:MAX_EXAMPLES]:
            add("repetitive_naming", None, n=0, example=name)

    snake = sum(1 for n in idents if re.match(r"^[a-z]+(_[a-z]+)+$", n))
    camel = sum(1 for n in idents if re.match(r"^[a-z]+([A-Z][a-z]+)+$", n))
    tab_indent = any(ln.startswith("\t") for ln in lines)
    space_indent = any(ln.startswith("    ") for ln in lines)
    if (snake >= 3 and camel >= 3) or (tab_indent and space_indent):
        add("inconsistent_conventions", None,
            n=min(snake, camel) if snake and camel else 1)

    func_starts = [i for i, ln in enumerate(lines) if _DEF_RX.match(ln)]
    if len(func_starts) >= 4:
        lengths = []
        for j, start in enumerate(func_starts):
            end = func_starts[j + 1] if j + 1 < len(func_starts) \
                else len(lines)
            lengths.append(end - start)
        mean = sum(lengths) / len(lengths)
        if mean > 0 and max(lengths) - min(lengths) <= max(2, mean * 0.5):
            add("uniform_structure", func_starts[0] + 1, n=len(lengths))

    lower = text.casefold()
    defensive = (len(_RX["defensive"].findall(text)) if any(
        t in lower for t in ("try", "except", "isinstance", "assert",
                             "none", "if not", "raise")) else 0)
    overeng = (len(_RX["overengineering"].findall(text)) if any(
        t in lower for t in ("factory", "manager", "abstract", "base",
                             "wrapper", "handler", "processor",
                             "engine", "abc", "protocol", "metaclass",
                             "injection", "singleton", "adapter",
                             "facade")) else 0)
    # Whole-text regex (C speed) + bisect line lookup, trigger-gated.
    line_starts = None
    for pattern, key, triggers in _LINE_PATTERNS:
        if not any(t in lower for t in triggers):
            if not (key == "provenance" and _HEX64_RX.search(lower)):
                continue
        count = len(_RX[key].findall(text))
        if not count:
            continue
        if line_starts is None:
            line_starts = [0]
            for ln in lines[:-1]:
                line_starts.append(line_starts[-1] + len(ln) + 1)
        add(pattern, None, n=count)
        for m in _RX[key].finditer(text):
            add(pattern, bisect.bisect_right(line_starts, m.start()),
                n=0)
            if len(hits[pattern]["lines"]) >= MAX_LINES_LISTED:
                break
    test_funcs = []
    imports = {}          # alias -> top-level module
    imported_names = set()
    if "import" in lower or "def test" in lower:
        for i, raw in enumerate(lines, 1):
            line = raw[:MAX_LINE]
            if "def test" in line:
                m = _DEF_RX.match(line)
                if m and m.group(1).startswith("test"):
                    test_funcs.append((i, m.group(1)))
            if "import" not in line:
                continue
            fm = _FROM_IMPORT_RX.match(line)
            if fm:
                mod = fm.group(1).lstrip(".")
                names = [p.strip().split(" as ")[-1].strip("()")
                         for p in fm.group(2).split(",")]
                for name in names:
                    if name and name != "*":
                        imported_names.add(name)
                        stem = mod.rsplit(".", 1)[-1]
                        if stem in local_defs and \
                                name not in local_defs[stem]:
                            add("unresolved_reference", i,
                                example=f"{stem}.{name}")
                imports[mod.split(".")[0]] = mod
                continue
            im = _IMPORT_RX.match(line)
            if im:
                for part in im.group(1).split(","):
                    part = part.strip()
                    if not part:
                        continue
                    if " as " in part:
                        mod, alias = [p.strip()
                                      for p in part.split(" as ")]
                    else:
                        mod, alias = part, part.split(".")[0]
                    imports[alias] = mod
                    imported_names.add(alias)

    n_lines = max(1, len([s for s in stripped if s]))
    if defensive >= 4 and defensive / n_lines >= 0.15:
        add("excessive_defensive_programming", None, n=defensive)
    if overeng >= 3:
        add("overengineering_signal", None, n=overeng)
    if len(set(imports.values())) >= 15:
        add("dependency_sprawl_signal", None,
            n=len(set(imports.values())))

    # Test functions with no assertion in their body (until next def
    # at same-or-less indent, approximated by next def line).
    for idx, (start, _name) in enumerate(test_funcs):
        end = test_funcs[idx + 1][0] if idx + 1 < len(test_funcs) \
            else len(lines) + 1
        body = "\n".join(lines[start:end - 1])
        if "assert" not in body and "expect(" not in body:
            add("weak_test_assertions", start)

    if _is_python(location, kind):
        defined = _definitions(text)
        known = defined | imported_names | _BUILTINS
        seen_unresolved = set()
        for i, raw in enumerate(lines, 1):
            line = raw[:MAX_LINE]
            if _DEF_RX.match(line) or _CLASS_RX.match(line):
                continue
            for mod, attr in _ATTR_CALL_RX.findall(line):
                target = imports.get(mod, "").rsplit(".", 1)[-1]
                if target in local_defs and \
                        attr not in local_defs[target] \
                        and (mod, attr) not in seen_unresolved:
                    seen_unresolved.add((mod, attr))
                    add("unresolved_reference", i,
                        example=f"{target}.{attr}")
            for name in _CALL_RX.findall(line):
                if name not in known and name not in seen_unresolved:
                    seen_unresolved.add(name)
                    add("unresolved_reference", i, example=name)
        # Unused imports: alias never referenced outside import lines.
        body_text = "\n".join(
            ln for ln in lines
            if not _IMPORT_RX.match(ln) and not _FROM_IMPORT_RX.match(ln))
        for alias in sorted(imports):
            if not re.search(rf"\b{re.escape(alias)}\b", body_text):
                add("dead_code_signal", None, example=alias)
    return hits


_SECRET_TRIGGERS = ("password", "passwd", "secret", "token", "api",
                    "private", "bearer", "akia", "asia", "abia",
                    "acca", "eyj", "begin", "internal",
                    "local", "corp", "lan", "intranet", "/home/",
                    "/users/", ":\\users\\", "author", "agent",
                    "borrowed", "copied", "adapted", "taken",
                    "forked", "'s")


def _meta(value, limit, secrets):
    """Always redact metadata: a bare credential-shaped token in a
    file name / artifact id / corroboration note matches no
    assignment pattern and no trigger, so any fast path that skips
    redaction leaks it verbatim (review defect, 223e2b8)."""
    return _redact_metadata(value, limit, secrets)


def analyze_ai_breadcrumbs(artifacts):
    """artifacts: iterable of {artifact_id?, repo?, kind, location,
    text, corroboration?} dicts.

    Pure function, bounded, never raises on junk input, never emits a
    suspected secret value or a raw matched line, never issues an
    authorship verdict or score.
    """
    errors = []
    prepared = []
    secret_values = set()
    total_chars = 0
    truncated = False
    raw_list = list(artifacts or []) if not isinstance(
        artifacts, (str, bytes, dict)) else []
    if isinstance(artifacts, (str, bytes, dict)):
        errors.append("artifacts must be a list of objects; skipped")
    if len(raw_list) > MAX_ARTIFACTS:
        truncated = True
    for art in raw_list[:MAX_ARTIFACTS]:
        if not isinstance(art, dict):
            errors.append("non-object artifact skipped")
            continue
        text = art.get("text")
        if not isinstance(text, str):
            continue
        if len(text) > MAX_TEXT:
            truncated = True
            text = text[:MAX_TEXT]
        if total_chars + len(text) > MAX_TOTAL_CHARS:
            truncated = True
            errors.append("total character budget reached; "
                          "remaining artifacts not scanned")
            break
        total_chars += len(text)
        # Dangerous values are collected from text AND metadata so
        # they can be scrubbed from every emitted field; they are
        # never emitted themselves.
        meta_blob = " ".join(str(art.get(k) or "") for k in
                             ("artifact_id", "repo", "kind",
                              "location", "corroboration"))
        blob_lower = (text + " " + meta_blob).casefold()
        if any(t in blob_lower for t in _SECRET_TRIGGERS):
            secrets = (
                _secret_values(text, _candidate_patterns(text))
                | _dangerous_values(text)
                | _dangerous_values(meta_blob)
                | _secret_values(meta_blob,
                                 _candidate_patterns(meta_blob)))
        else:
            secrets = set()
        secret_values |= secrets
        corr_raw = art.get("corroboration")
        if isinstance(corr_raw, str):
            corr_raw = [corr_raw]
        corroboration = []
        if isinstance(corr_raw, list):
            for c in corr_raw[:10]:
                if isinstance(c, str) and c.strip():
                    corroboration.append(
                        _meta(c, 200, secrets))
        prepared.append({
            # Sequential unless caller supplied an id: repo names
            # repeat across files and would collide as ids.
            "artifact_id": _meta(
                art.get("artifact_id")
                or f"A{len(prepared) + 1:03d}", 200, secrets),
            "kind": _meta(art.get("kind") or "text", 50,
                                     secrets),
            "location": _meta(art.get("location") or "",
                                         300, secrets),
            "text": text,
            "corroboration": corroboration,
            "lines": text.count("\n") + 1 if text else 0,
        })

    local_defs = {}
    for p in prepared:
        stem = _stem(p["location"])
        if stem and _is_python(p["location"], p["kind"]):
            local_defs.setdefault(stem, set()).update(
                _definitions(p["text"]))

    per_artifact = []
    pattern_artifacts = Counter()
    for p in prepared:
        hits = _scan_artifact(p["text"], p["location"], p["kind"],
                              local_defs)
        per_artifact.append(hits)
        for pattern in hits:
            if hits[pattern]["count"] > 0:
                pattern_artifacts[pattern] += 1

    findings = []
    for p, hits in zip(prepared, per_artifact):
        co_located = [name for name in
                      ("provenance_record", "generated_file_header")
                      if hits.get(name, {}).get("count", 0) > 0]
        for pattern in sorted(hits):
            h = hits[pattern]
            if h["count"] <= 0:
                continue
            if len(findings) >= MAX_FINDINGS:
                truncated = True
                break
            (category, nuisance, forensic, evidence_class,
             observed, limitations) = PATTERN_INFO[pattern]
            corroboration = list(p["corroboration"])
            if evidence_class != "provenance":
                for name in co_located:
                    note = (f"co-located {name} in same artifact "
                            "(recorded separately; does not promote "
                            "this evidence)")
                    if note not in corroboration:
                        corroboration.append(note)
            n_art = pattern_artifacts[pattern]
            (tax_class, reliability, risk, maint_value,
             establishes, suggests) = TAXONOMY[pattern]
            findings.append({
                "artifact_id": p["artifact_id"],
                "category": category,
                "taxonomy_class": tax_class,
                "reliability_rating": {
                    "tier": reliability,
                    "basis": _RELIABILITY_BASIS[tax_class],
                    "scope": "how reliably this artifact class "
                             "supports interpretation; not an "
                             "authorship or identity measure",
                },
                "dangerous": pattern == "dangerous_disclosure",
                "risk_severity": risk,
                "security_privacy_risk": (
                    "high: secret-like/internal artifact present, "
                    "value redacted; human must check liveness and "
                    "rotate anything real"
                    if pattern == "dangerous_disclosure" else
                    f"{risk}: no secret-like value in this finding; "
                    "risk is from the pattern class, values redacted"),
                "establishes": establishes,
                "suggests": suggests,
                "maintenance_provenance_value": maint_value,
                "helpful_boost": pattern in HELPFUL_BOOST,
                "pattern_type": pattern,
                "location": p["location"],
                "kind": p["kind"],
                "lines": h["lines"],
                "observed_pattern": observed,
                "frequency": h["count"],
                "scope": ("multiple_artifacts" if n_art > 1
                          else "single_artifact"),
                "scope_artifact_count": n_art,
                "nuisance_score": nuisance,
                "forensic_value": forensic,
                "evidence_class": evidence_class,
                "evidence_label": _evidence_label(evidence_class,
                                                  corroboration),
                "provenance_evidence": evidence_class == "provenance",
                "label": "directly_present",
                "interpretation_label": "plausible_explanation",
                "alternative_explanations": list(_ORDINARY),
                "confidence": {
                    "presence": "directly_present",
                    "meaning": "plausible_explanation",
                    "tier": "established" if evidence_class in
                            ("residue", "provenance") else "signal_only",
                },
                "corroboration": corroboration,
                "limitations": limitations,
                "examples": [_scrub_credential_tokens(e) for e in h["examples"]],
                "would_falsify": [
                    "provenance records showing a different "
                    "production process",
                    "context showing fixture/example/template use",
                    "baseline of matched human-written artifacts "
                    "showing the same rate"],
            })

    total_lines = sum(p["lines"] for p in prepared)
    by_category = Counter(f["category"] for f in findings)
    by_pattern = Counter(f["pattern_type"] for f in findings)
    rates = {}
    for pattern in sorted(by_pattern):
        occ = sum(f["frequency"] for f in findings
                  if f["pattern_type"] == pattern)
        rates[pattern] = {
            "artifacts_with_pattern": pattern_artifacts[pattern],
            "occurrences": occ,
            "occurrences_per_1000_lines": (
                round(occ * 1000 / total_lines, 3) if total_lines
                else None),
        }
    report = {
        "guardrail": GUARDRAIL,
        "verdict": None,
        "artifacts_scanned": len(prepared),
        "total_lines": total_lines,
        "errors": errors[:50],
        "truncated": truncated,
        "score_method": (
            "nuisance_score, forensic_value, and "
            "maintenance_provenance_value are separate ordinal "
            "rubrics (0 none, 1 low, 2 medium, 3 high) assigned per "
            "pattern type; risk_severity and reliability_rating are "
            "separate labelled tiers. None are ever combined. "
            "frequency and scope describe this instance. No field "
            "measures authorship or identity: personality != "
            "identity, pattern != proof."),
        "counts_by_category": {c: by_category.get(c, 0)
                               for c in CATEGORIES},
        "counts_by_taxonomy_class": {
            c: sum(1 for f in findings if f["taxonomy_class"] == c)
            for c in TAXONOMY_CLASSES},
        "dangerous_count": sum(1 for f in findings if f["dangerous"]),
        "helpful_boost_count": sum(1 for f in findings
                                   if f["helpful_boost"]),
        "recommendations": [
            {"recommendation": name, "detail": detail,
             "present_in_scan": any(p in by_pattern for p in pats),
             "note": "deliberate provenance: a good breadcrumb "
                     "left on purpose, checkable by a later reader"}
            for name, detail, pats in RECOMMENDATIONS],
        "counts_by_pattern": dict(sorted(by_pattern.items())),
        # Separate distributions, deliberately no combined total.
        "nuisance_score_distribution": {
            str(k): v for k, v in sorted(Counter(
                f["nuisance_score"] for f in findings).items())},
        "forensic_value_distribution": {
            str(k): v for k, v in sorted(Counter(
                f["forensic_value"] for f in findings).items())},
        "pattern_rates": rates,
        "findings": findings,
        "self_attack": {
            "note": "Every pattern here has ordinary human causes "
                    "(verbose humans, templates, formatters, non-AI "
                    "codegen). Rates mean little without a matched "
                    "baseline; see docs/ai-breadcrumbs.md. Stylistic "
                    "findings are not provenance evidence, with or "
                    "without corroboration.",
        },
    }
    return _scrub(report, secret_values)


def compare_ai_breadcrumb_baselines(baseline_report, subject_report):
    """Side-by-side pattern rates for two reports. Descriptive only:
    differences are listed, never classified, and no combined score
    is produced. Baselines must come from provenance-labelled samples
    (see docs/ai-breadcrumbs.md), never from classifier predictions."""
    def rates(report):
        if not isinstance(report, dict):
            return {}
        r = report.get("pattern_rates")
        return r if isinstance(r, dict) else {}

    base, subj = rates(baseline_report), rates(subject_report)
    rows = []
    for pattern in sorted(set(base) | set(subj)):
        b = (base.get(pattern) or {}).get("occurrences_per_1000_lines")
        s = (subj.get(pattern) or {}).get("occurrences_per_1000_lines")
        rows.append({
            "pattern_type": pattern,
            "category": PATTERN_INFO.get(pattern, ("unknown",))[0],
            "baseline_per_1000_lines": b,
            "subject_per_1000_lines": s,
            "difference_per_1000_lines": (
                round(s - b, 3) if isinstance(b, (int, float))
                and isinstance(s, (int, float)) else None),
        })
    return {
        "guardrail": GUARDRAIL,
        "verdict": None,
        "method": "descriptive rate comparison only; a difference "
                  "is not a classification and ordinary causes "
                  "(task, language, size, template, author) must "
                  "be matched before any reading is attempted",
        "rows": rows,
    }
