"""Lacuna engine: absence, contradiction, provenance, epistemology.

Stdlib only. No verdicts. Every conclusion carries an epistemology label:
directly_present | logically_established | plausible_explanation |
insufficient_or_contradictory. Confidence is qualitative tiers with reasons;
numbers appear only in measured synthetic evaluation, never per-conclusion.

Explainable-window semantics (precise): an absence between bounding
records at prev_ts and next_ts is explainable iff a supplied window
[start, end] overlaps the OPEN interval (prev_ts, next_ts), i.e.
start < next_ts and end > prev_ts. A window covering only the next
record (start >= next_ts) or only the previous record (end <= prev_ts)
does not explain the missing middle. Overlap is deliberately
conservative against suspicion: any overlap with the period in which
the missing records were due labels the absence explainable. Without
both bounding timestamps, an absence is never labelled explainable.

Leading/trailing absence (before the first or after the last observed
sequence number / heartbeat) is undetectable: no bounding record, no
expectation, no inference.
"""
from __future__ import annotations

import hashlib
import json
import math
from collections import defaultdict
from datetime import datetime, timezone

LABELS = (
    "directly_present",
    "logically_established",
    "plausible_explanation",
    "insufficient_or_contradictory",
)
MAX_MISSING_SEQ_LISTED = 100
# Nesting deeper than this is treated as unusable evidence, recorded as
# an ingest error, never recursed into. Bounds _clean_value/canonical so
# adversarial nesting cannot RecursionError the engine or the CLI.
MAX_DEPTH = 100

ORDINARY_GAP = [
    "log rotation or retention expiry removed the records",
    "the source was down, restarting, or not yet deployed",
    "records were generated but lost in transit or buffering",
    "clock or sequence numbering reset after a restart",
    "the expectation itself is wrong (no record was ever due)",
]
ORDINARY_CONTRADICTION = [
    "the systems observed different stages of the same event",
    "clock skew makes the order only appear reversed",
    "one system recorded a retry, cache, or stale read",
    "the shared identifier was reused for a different event",
    "a transformation or export step altered a field",
]


class _TooDeepError(ValueError):
    """Value nested deeper than MAX_DEPTH; unusable, recorded, absent."""


def _clean_key(key):
    if isinstance(key, str):
        return key
    try:
        return str(key)
    except RecursionError:
        return "<unusable key>"


def _clean_value(value, _depth=0):
    """Deep-copy into strict-JSON-safe data: non-finite floats -> None,
    tuples -> lists, non-string dict keys -> strings, other types -> str.
    Raises _TooDeepError past MAX_DEPTH instead of recursing to a
    RecursionError; callers record it and treat the value as absent."""
    if value is None or isinstance(value, (bool, str)):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, dict):
        if _depth >= MAX_DEPTH:
            raise _TooDeepError(
                f"value nested deeper than {MAX_DEPTH} levels")
        return {_clean_key(k): _clean_value(v, _depth + 1)
                for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        if _depth >= MAX_DEPTH:
            raise _TooDeepError(
                f"value nested deeper than {MAX_DEPTH} levels")
        return [_clean_value(v, _depth + 1) for v in value]
    try:
        text = str(value)
    except RecursionError:
        raise _TooDeepError(
            f"value nested deeper than {MAX_DEPTH} levels") from None
    return text if len(text) <= 500 else text[:500] + "...[truncated]"


def canonical(obj) -> str:
    return json.dumps(_clean_value(obj), sort_keys=True,
                      separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def parse_ts(value):
    """Epoch seconds from a number or ISO-8601 string; None if unusable.

    Naive ISO-8601 timestamps (no offset) are assumed to be UTC. That is
    a disclosed assumption, not a discovery: supply an offset if the
    source clock was not UTC.
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        try:
            return float(value) if math.isfinite(value) else None
        except OverflowError:  # int too large for a finite float
            return None
    if isinstance(value, str):
        text = value.strip()
        try:
            return float(text) if _looks_numeric(text) else _parse_iso(text)
        except (ValueError, OverflowError):
            return None
    return None


def _looks_numeric(text):
    try:
        return math.isfinite(float(text))
    except ValueError:
        return False


def _parse_iso(text):
    dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)  # naive ISO assumed UTC
    return dt.timestamp()


def _coerce_number(value):
    """Finite float from int/float/numeric-string; None otherwise."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        try:
            return float(value) if math.isfinite(value) else None
        except OverflowError:  # int too large for a finite float
            return None
    if isinstance(value, str):
        try:
            out = float(value.strip())
        except ValueError:
            return None
        return out if math.isfinite(out) else None
    return None


def _coerce_seq(value):
    """Sequence numbers: ints, or finite integral floats (3.0 -> 3).
    Non-integral floats, bools, strings, and containers are unusable."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and math.isfinite(value) and value.is_integer():
        return int(value)
    return None


def _coerce_id(value):
    """Identifiers/labels: strings kept, ints coerced to string.
    Containers and other types are unusable (unhashable-safe)."""
    if isinstance(value, str):
        return value
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    return None


_ID_FIELDS = ("source", "event_id", "state", "kind", "after")


def _sanitize_record(obj, line, errors):
    """Validate/coerce known fields. Unusable fields become None and are
    recorded in errors; the record itself is kept, never silently dropped
    and never allowed to crash analysis."""
    if not isinstance(obj, dict):
        obj = {}
    # Clean field by field so one over-deep field is recorded and nulled
    # without discarding the rest of the record.
    rec, depth_errored = {}, set()
    for key, value in obj.items():
        field = _clean_key(key)
        try:
            rec[field] = _clean_value(value)
        except _TooDeepError:
            rec[field] = None
            depth_errored.add(field)
            errors.append({"line": line, "field": field,
                           "error": f"{field} nested deeper than "
                                    f"{MAX_DEPTH} levels; treated as absent"})
    for field in _ID_FIELDS:
        if field in rec and rec[field] is not None:
            coerced = _coerce_id(rec[field])
            if coerced is None:
                errors.append({"line": line, "field": field,
                               "error": f"unusable {field} type "
                                        f"{type(obj.get(field)).__name__}; treated as absent"})
            rec[field] = coerced
    # Check the ORIGINAL value: _clean_value nulls non-finite floats, so
    # seq=inf / 1e999 must still be recorded here, not silently nulled.
    if "seq" in obj and obj.get("seq") is not None:
        coerced = _coerce_seq(obj.get("seq"))
        if coerced is None and "seq" not in depth_errored:
            errors.append({"line": line, "field": "seq",
                           "error": "unusable seq (need int or integral float); "
                                    "treated as absent"})
        rec["seq"] = coerced
    rec["_line"] = line
    rec["_ts"] = parse_ts(obj.get("ts"))
    if "ts" in obj and obj.get("ts") is not None and rec["_ts"] is None:
        errors.append({"line": line, "field": "ts",
                       "error": "unusable ts; treated as absent"})
    return rec


def _reject_constant(name):
    raise ValueError(f"non-strict JSON constant {name} not allowed")


def ingest_lines(lines):
    """Parse JSONL. Malformed lines become errors, never silent drops.
    NaN/Infinity constants are rejected as invalid strict JSON."""
    records, errors = [], []
    for i, line in enumerate(lines, 1):
        if isinstance(line, str) and not line.strip():
            continue
        try:
            obj = (json.loads(line, parse_constant=_reject_constant)
                   if isinstance(line, str) else line)
        except RecursionError:
            # The JSON parser itself recurses; parser-breaking nesting
            # (~10000 deep) must be a recorded ingest error, not a crash.
            errors.append({"line": i,
                           "error": f"record nested deeper than the parser "
                                    f"limit (>{MAX_DEPTH} levels); skipped"})
            continue
        except (ValueError, TypeError) as exc:
            errors.append({"line": i, "error": f"invalid JSON: {exc}"})
            continue
        if not isinstance(obj, dict):
            errors.append({"line": i, "error": "record is not a JSON object"})
            continue
        records.append(_sanitize_record(obj, i, errors))
    return records, errors


def _record_body(rec):
    """Full record body for hashing: strip ONLY the engine's own _line/_ts.
    Any other underscore field is evidence and tampering with it is
    detected."""
    return {k: v for k, v in rec.items() if k not in ("_line", "_ts")}


def provenance_chain(records, transformations=()):
    """Hash-chain evidence as received, then each transformation step.

    Tamper-evident, not tamper-proof, and proves nothing about whether the
    original records were truthful. A hash of a lie is a well-preserved lie.
    """
    chain, prev = [], "0" * 64
    for rec in records:
        digest = sha256_text(prev + canonical(_record_body(rec)))
        chain.append({"kind": "record", "line": rec.get("_line"),
                      "source": _coerce_id(rec.get("source")),
                      "seq": _coerce_seq(rec.get("seq")),
                      "prev": prev, "hash": digest})
        prev = digest
    for step in transformations:
        digest = sha256_text(prev + canonical(step))
        chain.append({"kind": "transformation", "step": _clean_value(step),
                      "prev": prev, "hash": digest})
        prev = digest
    return chain


def _safe_canonical(obj):
    """canonical(), or None if the value is nested past MAX_DEPTH."""
    try:
        return canonical(obj)
    except (_TooDeepError, RecursionError):
        return None


def verify_chain(chain, records=None, transformations=None,
                 expected_head=None, expected_entries=None):
    """Verify linkage and, where the inputs allow, completeness.

    Truncation/extra-entry detection requires an anchor: supplied
    records (+ transformations) fix the expected entry count, or the
    caller supplies expected_head / expected_entries recorded at chain
    creation. With no anchor, a truncated chain is indistinguishable
    from a complete shorter one and the result says so
    (truncation_check: not_checked...) instead of implying otherwise.
    """
    if not isinstance(chain, (list, tuple)):
        return {"valid": False, "reason": "chain is not a list"}
    chain = list(chain)
    if expected_entries is not None and len(chain) != expected_entries:
        return {"valid": False,
                "reason": f"entry count {len(chain)} != expected {expected_entries} "
                          "(truncated or extra entries)",
                "entries": len(chain)}
    record_entries = [e for e in chain
                      if isinstance(e, dict) and e.get("kind") == "record"]
    transform_entries = [e for e in chain
                         if isinstance(e, dict) and e.get("kind") == "transformation"]
    if records is not None:
        records = list(records)
        if records and not chain:
            return {"valid": False,
                    "reason": "empty chain but records supplied (truncated to nothing)",
                    "entries": 0}
        if len(record_entries) != len(records):
            return {"valid": False,
                    "reason": f"chain has {len(record_entries)} record entries for "
                              f"{len(records)} records (truncated or extra entries)",
                    "entries": len(chain)}
    if transformations is not None and \
            len(transform_entries) != len(list(transformations)):
        return {"valid": False,
                "reason": "transformation entry count mismatch "
                          "(truncated or extra entries)",
                "entries": len(chain)}
    if records is not None and transformations is not None and \
            len(chain) != len(records) + len(list(transformations)):
        return {"valid": False, "reason": "total entry count mismatch",
                "entries": len(chain)}

    prev = "0" * 64
    rec_iter = iter(records) if records is not None else None
    step_iter = iter(transformations) if transformations is not None else None
    for entry in chain:
        if not isinstance(entry, dict):
            return {"valid": False, "reason": "chain entry is not an object"}
        if entry.get("prev") != prev:
            return {"valid": False, "reason": "prev-hash linkage broken",
                    "at": entry.get("line")}
        kind = entry.get("kind")
        if kind == "record":
            if rec_iter is not None:
                try:
                    rec = next(rec_iter)
                except StopIteration:
                    return {"valid": False,
                            "reason": "more chain entries than records"}
                body = _safe_canonical(_record_body(rec))
                if body is None or sha256_text(prev + body) != entry.get("hash"):
                    return {"valid": False,
                            "reason": "record hash mismatch (tampered or reordered)",
                            "at": entry.get("line")}
        elif kind == "transformation":
            step = entry.get("step")
            if step_iter is not None:
                try:
                    supplied = next(step_iter)
                except StopIteration:
                    return {"valid": False,
                            "reason": "more transformation entries than supplied"}
                if _safe_canonical(supplied) is None or \
                        _safe_canonical(supplied) != _safe_canonical(step):
                    return {"valid": False,
                            "reason": "transformation step mismatch (tampered)"}
            step_body = _safe_canonical(step)
            if step_body is None or sha256_text(prev + step_body) != entry.get("hash"):
                return {"valid": False, "reason": "transformation hash mismatch"}
        else:
            return {"valid": False, "reason": f"unknown chain entry kind {kind!r}"}
        if not isinstance(entry.get("hash"), str):
            return {"valid": False, "reason": "chain entry hash missing/not a string"}
        prev = entry["hash"]
    if expected_head is not None and prev != expected_head:
        return {"valid": False,
                "reason": "head hash mismatch (truncated, extended, or altered)",
                "head": prev, "entries": len(chain)}
    anchored = (records is not None or transformations is not None
                or expected_head is not None or expected_entries is not None)
    return {"valid": True, "head": prev, "entries": len(chain),
            "truncation_check": "anchored" if anchored else
            "not_checked_no_records_or_expected_head_supplied"}


def _conclusion(cid, statement, label, tier, reasons, competing, falsifiers, evidence):
    assert label in LABELS
    return {"id": cid, "statement": statement, "label": label,
            "confidence_tier": tier, "tier_reasons": reasons,
            "competing_explanations": competing,
            "would_falsify": falsifiers, "evidence": evidence,
            "verdict": None}


def _window_explains(prev_ts, next_ts, windows):
    """True iff a window overlaps the open interval (prev_ts, next_ts).
    See module docstring for the precise semantics."""
    if prev_ts is None or next_ts is None or not prev_ts < next_ts:
        return False
    return any(w["start"] < next_ts and w["end"] > prev_ts for w in windows)


def _validate_params(skew, heartbeat_interval, explainable_windows, errors):
    clean_skew = {}
    if skew is None:
        skew = {}
    if not isinstance(skew, dict):
        errors.append({"field": "skew", "error": "skew must be a mapping; ignored"})
        skew = {}
    for source, bound in skew.items():
        key = _coerce_id(source)
        value = _coerce_number(bound)
        if key is None or value is None or value < 0:
            errors.append({"field": "skew",
                           "error": f"unusable skew bound for {source!r}: {bound!r}; ignored"})
            continue
        clean_skew[key] = value
    clean_heartbeat = None
    if heartbeat_interval is not None:
        value = _coerce_number(heartbeat_interval)
        if value is None or value <= 0:
            errors.append({"field": "heartbeat_interval",
                           "error": f"unusable heartbeat interval "
                                    f"{heartbeat_interval!r}; ignored"})
        else:
            clean_heartbeat = value
    clean_windows = []
    if explainable_windows is None:
        explainable_windows = ()
    if isinstance(explainable_windows, (str, dict)) or \
            not hasattr(explainable_windows, "__iter__"):
        errors.append({"field": "explainable_windows",
                       "error": "explainable_windows must be a list of "
                                "{start,end,reason}; ignored"})
        explainable_windows = ()
    for w in explainable_windows:
        if not isinstance(w, dict):
            errors.append({"field": "explainable_windows",
                           "error": f"malformed window {w!r}; ignored"})
            continue
        start, end = parse_ts(w.get("start")), parse_ts(w.get("end"))
        if start is None or end is None or end < start:
            errors.append({"field": "explainable_windows",
                           "error": f"malformed window bounds {w!r}; ignored"})
            continue
        reason = w.get("reason")
        clean_windows.append({"start": start, "end": end,
                              "reason": reason if isinstance(reason, str) else None})
    return clean_skew, clean_heartbeat, clean_windows


def definitely_before(a, b):
    """True iff timeline entry a's interval ends before b's begins.
    Timeline list order is a display sort, NOT established event order;
    this predicate is the only order claim the engine makes."""
    return bool(a.get("interval") and b.get("interval")
                and a["interval"][1] < b["interval"][0])


def analyze(records, errors=(), skew=None, heartbeat_interval=None,
            explainable_windows=()):
    """Analyze ingested records. Adversarial field types and parameters
    are validated/coerced; unusable values are recorded in ingest_errors
    and treated as absent. Analysis never crashes on bad input types.

    skew: {source: max_abs_skew_seconds} -> interval timeline, never fake
    exact cross-source order. explainable_windows: [{start,end,reason}];
    see module docstring for overlap semantics.
    """
    clean_errors = []
    for e in (errors or ()):
        if isinstance(e, dict):
            try:
                clean_errors.append(_clean_value(e))
            except _TooDeepError:
                clean_errors.append(
                    {"error": f"ingest error entry nested deeper than "
                              f"{MAX_DEPTH} levels; omitted"})
        else:
            try:
                text = str(e)
                clean_errors.append(
                    {"error": text if len(text) <= 500
                     else text[:500] + "...[truncated]"})
            except RecursionError:
                clean_errors.append({"error": "unusable ingest error entry; omitted"})
    errors = clean_errors
    param_errors = []
    skew, heartbeat_interval, explainable_windows = _validate_params(
        skew, heartbeat_interval, explainable_windows, param_errors)
    errors.extend(param_errors)
    clean_records = []
    for i, rec in enumerate(records or (), 1):
        if not isinstance(rec, dict):
            errors.append({"line": i, "error": "record is not an object; skipped"})
            continue
        line = rec.get("_line") if isinstance(rec.get("_line"), int) else i
        clean_records.append(_sanitize_record(rec, line, errors))
    records = clean_records
    findings, conclusions = [], []
    cid = 0

    def add(statement, label, tier, reasons, competing, falsifiers, evidence, finding):
        nonlocal cid
        cid += 1
        conclusions.append(_conclusion(f"C{cid}", statement, label, tier,
                                       reasons, competing, falsifiers, evidence))
        finding["conclusion_id"] = f"C{cid}"
        findings.append(finding)

    # --- interval timeline -------------------------------------------------
    timeline = []
    for rec in records:
        s = skew.get(rec.get("source"), 0.0)
        ts = rec.get("_ts")
        interval = None
        if ts is not None:
            lo, hi = ts - s, ts + s
            if math.isfinite(lo) and math.isfinite(hi):
                interval = [lo, hi]
            else:
                # Finite ts + finite skew can still overflow to inf
                # (1e308 + 1e308). Reject the interval and record it;
                # an inf bound would break strict-JSON output and any
                # order claim built on it.
                errors.append(
                    {"line": rec.get("_line"), "field": "interval",
                     "error": "ts +/- skew bound overflows the finite "
                              "range; interval treated as absent"})
        timeline.append({
            "line": rec.get("_line"), "source": rec.get("source"),
            "seq": rec.get("seq"), "event_id": rec.get("event_id"),
            "kind": rec.get("kind"), "state": rec.get("state"),
            "reported_ts": ts,
            "interval": interval,
            "skew_bound_s": s,
        })
    timeline.sort(key=lambda t: (t["interval"][0] if t["interval"] else math.inf,
                                 str(t["source"]),
                                 t["seq"] if isinstance(t["seq"], int) else -1))

    # --- absence: sequence gaps (bounded listing, exact count/range) -------
    by_source = defaultdict(list)
    for rec in records:
        if isinstance(rec.get("seq"), int):
            by_source[rec.get("source")].append(rec)
    for source, recs in sorted(by_source.items(), key=lambda kv: str(kv[0])):
        seen = {}
        for rec in recs:
            seen.setdefault(rec["seq"], []).append(rec)
        seqs = sorted(seen)
        for a, b in zip(seqs, seqs[1:]):
            if b > a + 1:
                missing_count = b - a - 1
                listed = list(range(a + 1, min(b, a + 1 + MAX_MISSING_SEQ_LISTED)))
                explainable = _window_explains(seen[a][0].get("_ts"),
                                               seen[b][0].get("_ts"),
                                               explainable_windows)
                add(
                    f"Source {source!r} sequence jumps {a} -> {b}; "
                    f"{missing_count} record(s) absent from the evidence as supplied.",
                    "logically_established", "established",
                    ["arithmetic on supplied sequence numbers"],
                    (["an explainable window (retention/rotation/downtime) overlaps "
                      "the period in which the missing records were due"]
                     if explainable else []) + ORDINARY_GAP +
                    ["records were deliberately deleted or withheld"],
                    ["producing the missing records",
                     "showing sequence numbers are not contiguous by design",
                     "a retention/rotation record covering the window"],
                    [{"source": source, "seq": a}, {"source": source, "seq": b}],
                    {"type": "sequence_gap", "source": source, "after_seq": a,
                     "before_seq": b, "missing_count": missing_count,
                     "missing_range": [a + 1, b - 1],
                     "missing_seq": listed,
                     "missing_seq_truncated": missing_count > len(listed),
                     "explainable": explainable,
                     "cause_label": "plausible_explanation" if explainable
                     else "insufficient_or_contradictory"})
        for seq, dupes in sorted(seen.items()):
            bodies = {canonical(_record_body(d)) for d in dupes}
            if len(dupes) > 1 and len(bodies) > 1:
                add(
                    f"Source {source!r} seq {seq} appears {len(dupes)} times with "
                    "different contents.",
                    "logically_established", "established",
                    ["direct comparison of supplied records"],
                    ORDINARY_CONTRADICTION +
                    ["one copy was altered after the fact"],
                    ["showing seq is not unique per source by design",
                     "an authoritative copy matching one version"],
                    [{"source": source, "seq": seq, "line": d.get("_line")} for d in dupes],
                    {"type": "duplicate_seq_conflict", "source": source, "seq": seq,
                     "count": len(dupes)})

    # --- absence: heartbeat gaps ------------------------------------------
    if heartbeat_interval:
        hb = defaultdict(list)
        for rec in records:
            if rec.get("kind") == "heartbeat" and rec.get("_ts") is not None:
                hb[rec.get("source")].append(rec)
        for source, recs in sorted(hb.items(), key=lambda kv: str(kv[0])):
            recs.sort(key=lambda r: r["_ts"])
            for a, b in zip(recs, recs[1:]):
                delta = b["_ts"] - a["_ts"]
                # Ratio form: 1.5 * interval can itself overflow to inf.
                # delta/ratio can overflow for extreme finite timestamps;
                # unrepresentable counts are None, never inf (strict JSON).
                ratio = delta / heartbeat_interval \
                    if math.isfinite(delta) else math.inf
                if ratio > 1.5:
                    expected = int(round(ratio)) - 1 \
                        if math.isfinite(ratio) else None
                    gap_seconds = delta if math.isfinite(delta) else None
                    expected_text = f"~{expected}" if expected is not None \
                        else "an unrepresentable number of"
                    gap_text = f"{delta:.0f}s" if gap_seconds is not None \
                        else "a span beyond the finite range"
                    explainable = _window_explains(a["_ts"], b["_ts"],
                                                   explainable_windows)
                    add(
                        f"Source {source!r} heartbeat gap of {gap_text} "
                        f"(interval {heartbeat_interval:g}s); {expected_text} heartbeat(s) absent.",
                        "logically_established", "strong",
                        ["gap exceeds 1.5x the stated heartbeat interval",
                         "count is an estimate from interval arithmetic"],
                        (["an explainable window overlaps the silent period"]
                         if explainable else [])
                        + ORDINARY_GAP + ["heartbeats were suppressed or deleted"],
                        ["downtime/maintenance records for the window",
                         "showing the heartbeat interval changed",
                         "the missing heartbeats from another collector"],
                        [{"source": source, "line": a.get("_line")},
                         {"source": source, "line": b.get("_line")}],
                        {"type": "heartbeat_gap", "source": source,
                         "gap_seconds": gap_seconds,
                         "expected_missing": expected,
                         "explainable": explainable,
                         "cause_label": "plausible_explanation" if explainable
                         else "insufficient_or_contradictory"})

    # --- contradiction vs lifecycle progression ----------------------------
    by_event = defaultdict(list)
    for rec in records:
        if rec.get("event_id") is not None:
            by_event[rec["event_id"]].append(rec)
    for event_id, recs in sorted(by_event.items(), key=lambda kv: str(kv[0])):
        states = {r.get("state") for r in recs if r.get("state") is not None}
        kinds = {r.get("kind") for r in recs if r.get("kind") is not None}
        if len(states) <= 1 and len(kinds) <= 1:
            continue
        sources = {r.get("source") for r in recs}
        seqs = [r.get("seq") for r in recs]
        sequential = (
            len(sources) == 1
            and all(isinstance(s, int) for s in seqs)
            and len(set(seqs)) == len(seqs))
        if sequential:
            ordered = sorted(recs, key=lambda r: r["seq"])
            stamps = [r.get("_ts") for r in ordered]
            if all(t is not None for t in stamps) and stamps != sorted(stamps):
                sequential = False
        evidence = [{"source": r.get("source"), "seq": r.get("seq"),
                     "state": r.get("state"), "kind": r.get("kind"),
                     "line": r.get("_line")} for r in recs]
        if sequential:
            # Same source, distinct increasing seq: started -> finished is
            # a lifecycle, not an established contradiction.
            add(
                f"Event {event_id!r} is reported by a single source "
                f"({next(iter(sources))!r}) in sequential records with "
                f"state(s) {sorted(map(str, states))} / kind(s) "
                f"{sorted(map(str, kinds))}. Consistent with a lifecycle "
                "progression; not an established contradiction.",
                "plausible_explanation", "moderate",
                ["single source with distinct, increasing sequence numbers",
                 "state change over time is ordinary lifecycle behavior"],
                ["the identifier was reused for a different event",
                 "a later record was altered after the fact",
                 "the source itself recorded inconsistent states"],
                ["a second source reporting a conflicting state at the same stage",
                 "showing the identifier denotes a single immutable state"],
                evidence,
                {"type": "lifecycle_progression", "event_id": event_id,
                 "states": sorted(map(str, states)),
                 "kinds": sorted(map(str, kinds)),
                 "sources": sorted(map(str, sources))})
        else:
            add(
                f"Event {event_id!r} is reported with conflicting "
                f"state(s) {sorted(map(str, states))} / kind(s) {sorted(map(str, kinds))} "
                f"across {len(recs)} record(s) from source(s) "
                f"{sorted(map(str, sources))}. At most one description is complete.",
                "insufficient_or_contradictory", "established",
                ["the conflict itself is directly comparable; which side is right is not"],
                ORDINARY_CONTRADICTION +
                ["one record was manipulated"],
                ["an independent third source for the same event",
                 "showing the identifier denotes a lifecycle, not a single state",
                 "provenance showing one record supersedes the other"],
                evidence,
                {"type": "state_contradiction", "event_id": event_id,
                 "states": sorted(map(str, states)),
                 "kinds": sorted(map(str, kinds)),
                 "sources": sorted(map(str, sources))})

    # --- contradiction: claimed order vs intervals -------------------------
    first_by_event = {}
    for t in timeline:
        if t["event_id"] is not None and t["event_id"] not in first_by_event:
            first_by_event[t["event_id"]] = t
    for rec in records:
        after = rec.get("after")
        if after is None or rec.get("event_id") is None:
            continue
        mine = first_by_event.get(rec["event_id"])
        other = first_by_event.get(after)
        if mine and other and definitely_before(mine, other):
            add(
                f"Event {rec['event_id']!r} claims to be after {after!r}, but its "
                "time interval ends before that event's interval begins, even "
                "allowing the stated clock-skew bounds.",
                "insufficient_or_contradictory", "strong",
                ["intervals are disjoint in the wrong order under stated skew bounds",
                 "depends on skew bounds being honest"],
                ORDINARY_CONTRADICTION +
                ["the 'after' claim or a timestamp was manipulated"],
                ["wider, evidenced clock-skew bounds that make intervals overlap",
                 "showing 'after' means logical dependency, not time order"],
                [{"event_id": rec["event_id"]}, {"event_id": after}],
                {"type": "order_contradiction", "event_id": rec["event_id"],
                 "after": after})

    conclusions.insert(0, _conclusion(
        "C0",
        f"{len(records)} record(s) supplied from "
        f"{len({r.get('source') for r in records})} source(s); "
        f"{len(errors)} malformed/unusable item(s) rejected or nulled and recorded.",
        "directly_present", "established",
        ["counted from the evidence as supplied"],
        ["records exist that were not supplied; this says nothing about them"],
        ["supplying more records changes the count, not the method"],
        [], ))

    transformations = [
        {"step": "ingest", "records": len(records), "errors": len(errors)},
        {"step": "analyze", "skew_bounds_s": skew,
         "heartbeat_interval_s": heartbeat_interval,
         "explainable_windows": explainable_windows},
    ]
    chain = provenance_chain(records, transformations)
    head = chain[-1]["hash"] if chain else "0" * 64
    report = {
        "tool": "lacuna", "version": "0.1.0",
        "guardrail": "No verdict. Suspicious != explainable != provable. "
                     "Absence is evidence only where a record was due.",
        "records": len(records), "ingest_errors": errors,
        "timeline": timeline,
        "timeline_order_warning": "Timeline list order is a display sort by "
                                  "interval start, NOT established event order. "
                                  "Order is established only where intervals "
                                  "are disjoint (definitely_before).",
        "findings": findings,
        "conclusions": conclusions,
        "provenance": {
            "chain": chain,
            "head": head, "entries": len(chain),
            "verification": verify_chain(chain, records, transformations,
                                         expected_head=head,
                                         expected_entries=len(chain)),
            "note": "Hash chain is tamper-evident for what was supplied; "
                    "it does not prove originals were truthful. Record the "
                    "head/entries at creation: without that anchor, a "
                    "truncated chain cannot be distinguished from a "
                    "complete shorter one."},
        "verdict": None,
    }
    report["self_attack"] = apply_self_attack(report)
    return report


def self_attack(report):
    """Adversarial pass with a real downgrade path.

    Rules (applied by apply_self_attack, which mutates conclusion labels):
    - plausible_explanation at tier weak/insufficient, or with no
      evidence cited, is downgraded to insufficient_or_contradictory:
      a plausible story with weak support is not a finding.
    - plausible_explanation at moderate+ tier with cited evidence
      (e.g. lifecycle progression) survives, labelled plausible.
    - logically_established / insufficient_or_contradictory survive as
      labelled; the attack records that ordinary explanations were not
      eliminated, so intent/guilt readings remain overclaim.
    - directly_present survives; presence proves supply, not completeness.
    """
    attacks = []
    for c in report["conclusions"]:
        label, tier = c.get("label"), c.get("confidence_tier")
        if label == "directly_present":
            attacks.append({"conclusion_id": c["id"],
                            "attack": "Supplied evidence may be a biased subset; "
                                      "presence proves supply, not completeness.",
                            "survives": True, "downgrade_to": None})
        elif label == "plausible_explanation" and (
                tier in ("weak", "insufficient") or not c.get("evidence")):
            attacks.append({
                "conclusion_id": c["id"],
                "attack": "Plausible explanation with weak/insufficient tier "
                          "or no cited evidence; ordinary alternatives were "
                          "not eliminated. Downgraded.",
                "survives": False,
                "downgrade_to": "insufficient_or_contradictory",
                "falsifiers_checked": c.get("would_falsify", [])})
        elif label == "plausible_explanation":
            attacks.append({
                "conclusion_id": c["id"],
                "attack": "Plausible explanation, not established; competing "
                          "explanations remain live and are listed first.",
                "survives": True, "downgrade_to": None,
                "falsifiers_checked": c.get("would_falsify", [])})
        else:
            attacks.append({
                "conclusion_id": c["id"],
                "attack": "Ordinary explanations were listed first and none were "
                          "eliminated by the evidence supplied; any reading of "
                          "intent, guilt, or manipulation would be overclaim.",
                "survives": label in ("logically_established",
                                      "insufficient_or_contradictory"),
                "downgrade_to": None,
                "falsifiers_checked": c.get("would_falsify", [])})
    return {"attacks": attacks,
            "note": "The engine attacks its own conclusions and downgrades "
                    "weak plausible explanations to "
                    "insufficient_or_contradictory. A conclusion that "
                    "survives is still not a verdict about any person."}


def apply_self_attack(report):
    """Run self_attack and apply its downgrades to conclusion labels,
    preserving the original label for audit."""
    result = self_attack(report)
    by_id = {c["id"]: c for c in report["conclusions"]}
    for attack in result["attacks"]:
        target = attack.get("downgrade_to")
        if target and attack["conclusion_id"] in by_id:
            conclusion = by_id[attack["conclusion_id"]]
            conclusion["original_label"] = conclusion["label"]
            conclusion["label"] = target
            conclusion["downgraded_by_self_attack"] = True
    return result
