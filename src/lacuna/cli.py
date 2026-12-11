"""CLI: lacuna demo | analyze FILE | generate | evaluate"""
from __future__ import annotations

import argparse
import json
import math
import sys

from .engine import analyze, ingest_lines, parse_ts
from .evaluate import evaluate
from .synthetic import HEARTBEAT, SKEW, generate


def _print_report(report):
    print(report["guardrail"])
    print(f"records={report['records']} errors={len(report['ingest_errors'])} "
          f"findings={len(report['findings'])} "
          f"provenance_valid={report['provenance']['verification']['valid']}")
    print("Timeline order is a display sort, not established event order.")
    for c in report["conclusions"]:
        print(f"\n[{c['id']}] ({c['label']}, tier={c['confidence_tier']}) {c['statement']}")
        print("  competing (ordinary first): " + "; ".join(c["competing_explanations"][:3]))
        print("  would falsify: " + "; ".join(c["would_falsify"]))
    print("\nSelf-attack: " + report["self_attack"]["note"])


def _strict_json(obj):
    return json.dumps(obj, indent=2, default=str, allow_nan=False)


def _parse_skew(items, parser):
    skew = {}
    for item in items:
        src, sep, secs = item.partition("=")
        if not sep or not src:
            parser.error(f"--skew expects source=seconds, got {item!r}")
        try:
            value = float(secs)
        except ValueError:
            parser.error(f"--skew seconds must be a number, got {item!r}")
        if not math.isfinite(value) or value < 0:
            parser.error(f"--skew bound must be finite and >= 0, got {item!r}")
        skew[src] = value
    return skew


def _parse_windows(items, parser):
    windows = []
    for item in items:
        parts = item.split(":", 2)
        if len(parts) < 2:
            parser.error("--explainable-window expects start:end[:reason] "
                         f"(epoch or ISO-8601), got {item!r}")
        start, end = parse_ts(parts[0]), parse_ts(parts[1])
        if start is None or end is None or end < start:
            parser.error(f"--explainable-window bounds unusable in {item!r}")
        windows.append({"start": start, "end": end,
                        "reason": parts[2] if len(parts) > 2 else None})
    return windows


def main(argv=None):
    p = argparse.ArgumentParser(prog="lacuna",
                                description="Forensics of absence. No verdicts.")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("demo", help="Ghost in the Logs synthetic demo")
    a = sub.add_parser("analyze", help="analyze a JSONL log file")
    a.add_argument("file")
    a.add_argument("--heartbeat", type=float, default=None,
                   help="heartbeat interval seconds (> 0)")
    a.add_argument("--skew", action="append", default=[],
                   help="source=seconds max clock-skew bound, repeatable")
    a.add_argument("--explainable-window", action="append", default=[],
                   help="start:end[:reason] retention/rotation/downtime "
                        "window (epoch or ISO-8601), repeatable")
    a.add_argument("--json", action="store_true")
    g = sub.add_parser("generate", help="write synthetic logs + ground truth")
    g.add_argument("--seed", type=int, default=7)
    g.add_argument("--out", default="ghost.jsonl")
    g.add_argument("--truth", default="ghost.truth.json")
    e = sub.add_parser("evaluate", help="synthetic evaluation")
    e.add_argument("--seeds", type=int, default=20)
    args = p.parse_args(argv)

    try:
        if args.cmd == "demo":
            records, truth = generate()
            ingested, errors = ingest_lines([json.dumps(r) for r in records])
            report = analyze(ingested, errors,
                             skew={s: abs(v) + 5 for s, v in SKEW.items()},
                             heartbeat_interval=HEARTBEAT,
                             explainable_windows=truth["explainable_windows"])
            print("GHOST IN THE LOGS — synthetic, leaked by accident, honest on purpose.\n")
            _print_report(report)
            print("\nEvaluation:", _strict_json(evaluate()))
            return 0
        if args.cmd == "analyze":
            if args.heartbeat is not None and (
                    not math.isfinite(args.heartbeat) or args.heartbeat <= 0):
                p.error("--heartbeat must be a finite number > 0")
            skew = _parse_skew(args.skew, p)
            windows = _parse_windows(args.explainable_window, p)
            try:
                with open(args.file, encoding="utf-8") as fh:
                    ingested, errors = ingest_lines(fh)
            except OSError as exc:
                print(f"error: cannot read {args.file!r}: {exc.strerror or exc}",
                      file=sys.stderr)
                return 2
            report = analyze(ingested, errors, skew=skew,
                             heartbeat_interval=args.heartbeat,
                             explainable_windows=windows)
            if args.json:
                print(_strict_json(report))
            else:
                _print_report(report)
            return 0
        if args.cmd == "generate":
            records, truth = generate(seed=args.seed)
            try:
                with open(args.out, "w", encoding="utf-8") as fh:
                    for r in records:
                        fh.write(json.dumps(r, allow_nan=False) + "\n")
                with open(args.truth, "w", encoding="utf-8") as fh:
                    json.dump(truth, fh, indent=2, allow_nan=False)
            except OSError as exc:
                print(f"error: cannot write output: {exc.strerror or exc}",
                      file=sys.stderr)
                return 2
            print(f"wrote {len(records)} records to {args.out}; truth to {args.truth}")
            return 0
        if args.cmd == "evaluate":
            if args.seeds <= 0:
                p.error("--seeds must be >= 1; zero seeds would report "
                        "vacuous perfect scores")
            print(_strict_json(evaluate(range(args.seeds))))
            return 0
    except (ValueError, RecursionError) as exc:
        # Belt and braces: ingest/analyze record deep nesting and
        # overflow as errors, but the CLI must never traceback on
        # adversarial input regardless.
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    sys.exit(main())
