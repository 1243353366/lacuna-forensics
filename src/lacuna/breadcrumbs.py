"""Breadcrumb forensics: accidental artifacts in public text.

Detects patterns developers leave behind (build paths, internal
hostnames, borrowed-from references, debug switches, marker
signatures...). Redaction is mandatory: a suspected secret value is
never printed; findings carry type, location, and a SHA-256 prefix
of the matched value only. Presence of a pattern is
directly_present; what it means is at most plausible_explanation.
Competing explanations always include ordinary causes (joke, test
fixture, example, false flag). Verdict is always None; no
attribution verdict is issued.
"""
from __future__ import annotations

import hashlib
import re
from collections import Counter, defaultdict

COMPETING = [
    "ordinary: joke, test fixture, example, or placeholder text",
    "accidental leak: artifact left without intent to disclose",
    "ego signature: deliberate marker claiming credit",
    "genuine breadcrumb: pointer left for a later reader",
    "false flag: planted to misdirect attribution",
    "deliberate rat-out: pointer intended to expose associates",
]
GUARDRAIL = (
    "No verdict. A breadcrumb pattern describes an artifact, not a "
    "person: no attribution verdict, no intent claim. Suspected "
    "secret values are redacted (hash prefix only). Presence is "
    "directly_present; meaning is at most plausible_explanation."
)
MAX_ARTIFACTS = 5000
MAX_TEXT = 200_000
MAX_FINDINGS = 2000

# (type, regex, secret_group or None, description)
PATTERNS = [
    ("secret_assignment",
     re.compile(r"(?i)\b(?:[\w-]*?(?:password|passwd|api[_-]?key|"
                r"secret|token|private[_-]?key)[\w-]*)\s*[:=]\s*"
                r"['\"]([^'\"]{3,})['\"]"),
     1, "secret-like assignment (value redacted)"),
    ("secret_assignment_unquoted",
     re.compile(r"(?i)\b(?:[\w-]*?(?:password|passwd|api[_-]?key|"
                r"secret|token|private[_-]?key)[\w-]*)\s*[:=]\s*"
                r"([A-Za-z0-9][A-Za-z0-9._~+/=-]{2,})"),
     1, "unquoted secret-like assignment (value redacted)"),
    ("bearer_token",
     re.compile(r"(?i)\b(?:Authorization\b\s*[:=]?\s*)?Bearer\s+"
                r"([A-Za-z0-9][A-Za-z0-9._~+/=-]{7,})"),
     1, "bearer token (value redacted)"),
    ("aws_access_key_id",
     re.compile(r"\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b"),
     1, "AWS access key id (value redacted)"),
    ("jwt_token",
     re.compile(r"\b(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\."
                r"[A-Za-z0-9_-]{10,})\b"),
     1, "JWT-shaped token (value redacted)"),
    ("todo_secret",
     re.compile(r"(?i)\b(TODO|FIXME|XXX|HACK)\b[^\n]{0,80}?"
                r"\b(password|secret|token|credential|key)\b"),
     None, "TODO/FIXME near secret vocabulary"),
    ("build_path_username",
     re.compile(r"(?i)(?:[A-Z]:\\Users\\|/home/|/Users/)"
                r"([A-Za-z0-9._-]{2,})[/\\]"),
     1, "build/home path containing a username (redacted)"),
    ("internal_hostname",
     re.compile(r"\b([a-z0-9][a-z0-9-]*\.(?:internal|local|corp|"
                r"lan|intranet))\b", re.I),
     1, "internal-looking hostname (redacted)"),
    ("user_agent_string",
     re.compile(r"(?i)\bUSER[_-]?AGENT\b\s*[:=]\s*['\"]([^'\"]+)['\"]"),
     1, "hard-coded user-agent string (value redacted)"),
    ("borrowed_from",
     re.compile(r"(?i)\b(borrowed|copied|adapted|taken|forked)\s+"
                r"from\s+([A-Za-z0-9_@./-]{2,40})"),
     2, "borrowed-from reference to a person/source (redacted)"),
    ("person_reference",
     re.compile(r"\b([A-Z][a-z]{2,})'s\s+(version|script|code|"
                r"implementation|deployment)\b"),
     1, "named-person comparison reference (name redacted)"),
    ("debug_backdoor_pattern",
     re.compile(r"(?i)(username\s*==\s*['\"]admin['\"]|"
                r"unlock[_ ]?everything|disable[_ ]?(logging|security|"
                r"monitoring)|bypass[_ ]?(auth|security|login)|"
                r"backdoor)"),
     None, "debug/admin bypass pattern"),
    ("disabled_feature",
     re.compile(r"(?i)(if\s*\(\s*false\s*\)|if\s+0\s*:|"
                r"FEATURE_[A-Z_]+\s*=\s*false|executeSuperSecret\w*)"),
     None, "disabled feature / dead-code switch"),
    ("angry_comment",
     re.compile(r"(?i)(DO NOT TOUCH|why is this still here|"
                r"i'?m sorry|TEMPORARY FIX|seriously temporary|"
                r"do not remove)"),
     None, "frustration/legacy comment marker"),
    ("timestamp_comment",
     re.compile(r"\b(20\d\d[-/]\d{1,2}[-/]\d{1,2}|\d{1,2}/\d{1,2}/"
                r"20\d\d)\b[^\n]{0,40}?\b(\d{1,2}:\d{2}\s*(?:AM|PM)?)\b"),
     None, "dated/timestamped comment-like text"),
    ("fake_variable_name",
     re.compile(r"(?i)\b(definitely_not_\w+|not_a_password|"
                r"secret_nuclear\w*|totally_not_\w+)\b"),
     None, "joke/fake secret variable name"),
    ("author_marker",
     re.compile(r"(?i)\bAUTHOR\b\s*[:=]?\s*['\"]([^'\"]+)['\"]"),
     1, "author/handle marker (value redacted)"),
    ("fbmd_metadata",
     re.compile(r"\b(FBMD[0-9A-Fa-f]{8,})\b"),
     1, "FBMD-shaped IPTC metadata identifier in text (value redacted); "
        "presence directly_present, purpose unknown"),
    ("todo_fixme",
     re.compile(r"\b(TODO|FIXME)\b"),
     None, "TODO/FIXME marker"),
]
_EMOJI_RE = re.compile(
    "[\U0001F300-\U0001FAFF\u2600-\u27BF\uFE0F]")

# Necessary-condition triggers per pattern type, checked once per
# artifact against the casefolded text (C-speed substring search;
# casefold, not lower, so Unicode IGNORECASE matches like
# "paſſword" still trip the "password" trigger)
# instead of running all 16 regexes on every line. Benchmark
# 2026-12-11: benign 100x200KB took 18.2s and 5000x2KB 9.3s with
# the per-line x per-pattern loop (~1s/MB), too slow at the stated
# MAX_ARTIFACTS x MAX_TEXT bounds. A pattern whose trigger is
# absent cannot match, so gating changes speed, never findings;
# equivalence is pinned by tests against the ungated pattern set.
# Each trigger set must stay a necessary condition for its regex:
# e.g. api[_-]?key/private[_-]?key imply "api"/"private" present,
# USER[_-]?AGENT implies "agent", i'?m sorry implies "m sorry".
_TRIGGERS = {
    "secret_assignment": ("password", "passwd", "secret", "token",
                          "api", "private"),
    "secret_assignment_unquoted": ("password", "passwd", "secret",
                                   "token", "api", "private"),
    "bearer_token": ("bearer",),
    "aws_access_key_id": ("akia", "asia", "abia", "acca"),
    "jwt_token": ("eyj",),
    "todo_secret": ("todo", "fixme", "xxx", "hack"),
    "build_path_username": ("/home/", "/users/", ":\\users\\"),
    "internal_hostname": (".internal", ".local", ".corp", ".lan",
                          ".intranet"),
    "user_agent_string": ("agent",),
    "borrowed_from": ("borrowed", "copied", "adapted", "taken",
                      "forked"),
    "person_reference": ("'s",),
    "debug_backdoor_pattern": ("admin", "unlock", "disable",
                               "bypass", "backdoor"),
    "disabled_feature": ("false", "executesupersecret"),
    "angry_comment": ("do not touch", "why is this still here",
                      "m sorry", "temporary fix",
                      "seriously temporary", "do not remove"),
    "fake_variable_name": ("definitely_not", "not_a_password",
                           "secret_nuclear", "totally_not"),
    "author_marker": ("author",),
    "fbmd_metadata": ("fbmd",),
}
# Patterns whose necessary condition is not a plain substring:
# disabled_feature also matches `if 0:`, timestamp_comment needs a
# 20xx year, todo_fixme is case-sensitive (TODO/FIXME only).
_TRIGGER_RES = {
    "disabled_feature": re.compile(r"if\s+0\s*:"),
    "timestamp_comment": re.compile(r"20\d\d"),
}


def _candidate_patterns(text):
    """PATTERNS subset that could match `text`, order preserved."""
    lower = text.casefold()
    out = []
    for entry in PATTERNS:
        typ = entry[0]
        if typ == "todo_fixme":
            if "TODO" in text or "FIXME" in text:
                out.append(entry)
            continue
        triggers = _TRIGGERS.get(typ)
        if triggers and any(t in lower for t in triggers):
            out.append(entry)
            continue
        trigger_re = _TRIGGER_RES.get(typ)
        if trigger_re is not None and trigger_re.search(lower):
            out.append(entry)
    return out


def _hash(value):
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:12]


_SECRET_TYPES = {t for t, _rx, g, _d in PATTERNS if g}


def _secret_values(text, candidates=None):
    vals = set()
    for typ, rx, group, _desc in (
            PATTERNS if candidates is None else candidates):
        if group:
            for m in rx.finditer(text):
                v = m.group(group)
                if v and len(v) >= 3:
                    vals.add(v)
    return vals


_CREDENTIAL_TOKEN_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{7,}")


def _scrub_credential_tokens(out):
    """Redact bare credential-shaped tokens (mixed letters+digits,
    >=8 chars) in metadata. A secret that appears only in a file
    name, artifact id, or corroboration note matches no assignment
    pattern, so pattern redaction alone leaks it verbatim. This
    over-redacts some ordinary names (oauth2-server, test1234);
    that is the accepted cost of metadata never becoming the leak.
    """
    def repl(m):
        tok = m.group(0)
        if any(c.isdigit() for c in tok) and any(c.isalpha() for c in tok):
            return "[redacted]"
        return tok
    return _CREDENTIAL_TOKEN_RE.sub(repl, out)


def _redact_metadata(value, limit, secret_values=()):
    """Metadata (repo/kind/location) is emitted verbatim in reports
    and exports, so it gets the same redaction as text: secret-like
    pattern matches and any secret value found in the artifact text
    are replaced before the field can reach JSON/export."""
    out = str(value or "")[:limit]
    for v in sorted(secret_values, key=len, reverse=True):
        if v in out:
            out = out.replace(v, "[redacted]")
    for typ, rx, group, _desc in _candidate_patterns(out):
        if group:
            out = rx.sub(f"[redacted:{typ}]", out)
    return _scrub_credential_tokens(out)[:limit]


def analyze_breadcrumbs(artifacts):
    """artifacts: iterable of {repo, kind, location, text} dicts.

    Pure function, bounded, never raises on junk input, never emits
    a suspected secret value.
    """
    findings, errors = [], []
    emoji_repos = defaultdict(set)
    marker_repos = defaultdict(set)
    scanned = 0
    for art in list(artifacts or [])[:MAX_ARTIFACTS]:
        if not isinstance(art, dict):
            errors.append("non-object artifact skipped")
            continue
        text = art.get("text")
        if not isinstance(text, str):
            continue
        text = text[:MAX_TEXT]
        candidates = _candidate_patterns(text)
        secrets = _secret_values(text, candidates)
        repo = _redact_metadata(art.get("repo") or "unknown", 200, secrets)
        kind = _redact_metadata(art.get("kind") or "text", 50, secrets)
        location = _redact_metadata(art.get("location") or "", 300, secrets)
        scanned += 1
        for emoji in set(_EMOJI_RE.findall(text)):
            if emoji != "\uFE0F":
                emoji_repos[emoji].add(repo)
        # Once the findings cap is full, no finding or marker can be
        # added (the cap check breaks before append), so scanning
        # further lines would only discard matches. Emoji/scanned
        # counting above still runs for every artifact, as before.
        if len(findings) >= MAX_FINDINGS or not candidates:
            continue
        for lineno, line in enumerate(text.splitlines(), 1):
            if len(findings) >= MAX_FINDINGS:
                break
            for typ, rx, secret_group, desc in candidates:
                for m in rx.finditer(line):
                    if len(findings) >= MAX_FINDINGS:
                        break
                    value = (m.group(secret_group)
                             if secret_group else m.group(0))
                    # Placeholder/example values are still reported but
                    # labelled; ordinary explanation stays first.
                    findings.append({
                        "id": f"B{len(findings)+1:03d}",
                        "type": typ,
                        "label": "directly_present",
                        "interpretation_label": "plausible_explanation",
                        "confidence_tier": "established",
                        "statement": (f"{desc} present in {repo} "
                                      f"({kind}) at {location}:{lineno}; "
                                      "meaning not established."),
                        "repo": repo, "kind": kind,
                        "location": location, "line": lineno,
                        "value_sha256_prefix": _hash(str(value)),
                        "value_redacted": True,
                        "competing_explanations": list(COMPETING),
                        "would_falsify": [
                            "context showing fixture/example/joke use",
                            "history showing deliberate planting by "
                            "another author (multi-author check)"],
                    })
                    if typ in ("author_marker", "user_agent_string"):
                        marker_repos[(typ, _hash(str(value)))].add(repo)
    # Cross-repo repetition: markers/emoji in >=2 repos.
    repeated = []
    for emoji, repos in sorted(emoji_repos.items()):
        if len(repos) >= 2:
            repeated.append({"marker_kind": "emoji",
                             "marker_sha256_prefix": _hash(emoji),
                             "repos": sorted(repos)[:50],
                             "repo_count": len(repos)})
    for (typ, h), repos in sorted(marker_repos.items()):
        if len(repos) >= 2:
            repeated.append({"marker_kind": typ,
                             "marker_sha256_prefix": h,
                             "repos": sorted(repos)[:50],
                             "repo_count": len(repos)})
    counts = Counter(f["type"] for f in findings)
    return {
        "guardrail": GUARDRAIL,
        "verdict": None,
        "artifacts_scanned": scanned,
        "errors": errors[:50],
        "truncated": len(findings) >= MAX_FINDINGS,
        "counts_by_type": dict(sorted(counts.items())),
        "findings": findings,
        "repeated_markers": repeated,
        "self_attack": {
            "note": "Pattern presence is established; every meaning "
                    "claim stays plausible at best. Shared templates, "
                    "fixtures, and multi-author history are ordinary "
                    "causes that stay live. Redaction prevents this "
                    "report itself becoming a leak.",
        },
    }


def artifacts_from_snapshot(snapshot):
    """Descriptions/top-level names from a github snapshot/enriched list."""
    repos = snapshot if isinstance(snapshot, list) else (
        snapshot.get("repos", []) if isinstance(snapshot, dict) else [])
    arts = []
    for r in repos:
        if len(arts) >= MAX_ARTIFACTS:
            break
        if not isinstance(r, dict) or r.get("private") or (
                isinstance(r.get("visibility"), str)
                and r["visibility"].strip().lower() == "private"):
            continue
        name = str(r.get("full_name") or r.get("name") or "unknown")
        if isinstance(r.get("description"), str):
            arts.append({"repo": name, "kind": "description",
                         "location": "description",
                         "text": r["description"]})
        top = r.get("top_level")
        if isinstance(top, list):
            arts.append({"repo": name, "kind": "file_names",
                         "location": "top_level",
                         "text": "\n".join(str(x) for x in top)})
    return arts
