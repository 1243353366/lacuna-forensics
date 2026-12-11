"""Evaluation on synthetic data only. Publish the number and the method.

Scored: unexplained sequence-gap detection (per missing record, via
range arithmetic — huge gaps are never expanded) and state-contradiction
detection (per event). Heartbeat deletions also create sequence gaps and
are counted as true positives in the gap score. NOT scored: heartbeat-gap
detection, duplicate-seq detection, order-contradiction detection, and
lifecycle-progression classification. Synthetic only.
"""
from __future__ import annotations

import json
from collections import defaultdict

from .engine import analyze, ingest_lines
from .synthetic import HEARTBEAT, SKEW, generate


def _pr(tp, fp, fn):
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    return {"tp": tp, "fp": fp, "fn": fn,
            "precision": round(precision, 3) if precision is not None else None,
            "recall": round(recall, 3) if recall is not None else None}


def _merge_ranges(ranges):
    merged = []
    for lo, hi in sorted(ranges):
        if merged and lo <= merged[-1][1] + 1:
            merged[-1][1] = max(merged[-1][1], hi)
        else:
            merged.append([lo, hi])
    return merged


def _range_total(merged):
    return sum(hi - lo + 1 for lo, hi in merged)


def _range_overlap(a_merged, b_merged):
    total, i, j = 0, 0, 0
    while i < len(a_merged) and j < len(b_merged):
        lo = max(a_merged[i][0], b_merged[j][0])
        hi = min(a_merged[i][1], b_merged[j][1])
        if lo <= hi:
            total += hi - lo + 1
        if a_merged[i][1] < b_merged[j][1]:
            i += 1
        else:
            j += 1
    return total


def _seqs_to_ranges(seqs):
    return _merge_ranges([(s, s) for s in seqs])


def evaluate(seeds=range(20)):
    seed_list = list(seeds)
    if not seed_list:
        raise ValueError("evaluate requires at least one seed; "
                         "zero seeds would report vacuous perfect scores")
    gap = [0, 0, 0]
    contra = [0, 0, 0]
    explainable_flagged_suspicious = 0
    for seed in seed_list:
        records, truth = generate(seed=seed)
        lines = [json.dumps(r) for r in records]
        ingested, errors = ingest_lines(lines)
        report = analyze(
            ingested, errors,
            skew={s: abs(v) + 5 for s, v in SKEW.items()},
            heartbeat_interval=HEARTBEAT,
            explainable_windows=truth["explainable_windows"])
        found_by_source = defaultdict(list)
        for f in report["findings"]:
            if f["type"] == "sequence_gap" and not f["explainable"]:
                lo, hi = f["missing_range"]
                found_by_source[f["source"]].append((lo, hi))
        true_by_source = defaultdict(list)
        for g in truth["sequence_gaps"] + truth["heartbeat_gaps"]:
            # Heartbeat deletions create sequence gaps too; they are real
            # absences and count as true positives, stated in the method.
            true_by_source[g["source"]].extend(g["missing_seq"])
        for source in set(found_by_source) | set(true_by_source):
            found = _merge_ranges(found_by_source.get(source, []))
            true = _seqs_to_ranges(true_by_source.get(source, []))
            tp = _range_overlap(found, true)
            gap[0] += tp
            gap[1] += _range_total(found) - tp
            gap[2] += _range_total(true) - tp
        for g in truth["explainable_gaps"]:
            found = _merge_ranges(found_by_source.get(g["source"], []))
            for s in g["missing_seq"]:
                if any(lo <= s <= hi for lo, hi in found):
                    explainable_flagged_suspicious += 1
        found_c = {f["event_id"] for f in report["findings"]
                   if f["type"] == "state_contradiction"}
        true_c = set(truth["state_contradictions"])
        contra[0] += len(found_c & true_c)
        contra[1] += len(found_c - true_c)
        contra[2] += len(true_c - found_c)
    return {
        "method": f"{len(seed_list)} synthetic seed(s), planted gaps/"
                  "contradictions/skew/manipulated duplicate/explainable "
                  "retention gap; analyzer given skew bounds and the "
                  "explainable window. Gap score counts heartbeat "
                  "deletions as true positives (they create sequence "
                  "gaps). Not scored: heartbeat-gap, duplicate-seq, and "
                  "order-contradiction detection. Synthetic only — not "
                  "real-world validation.",
        "seeds": len(seed_list),
        "unexplained_sequence_gap_detection": _pr(*gap),
        "state_contradiction_detection": _pr(*contra),
        "explainable_gap_records_flagged_suspicious": explainable_flagged_suspicious,
    }
