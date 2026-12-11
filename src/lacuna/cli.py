"""CLI: lacuna demo | analyze FILE | generate | evaluate | github"""
from __future__ import annotations

import argparse
import json
import os
import math
import sys

from .engine import analyze, ingest_lines, parse_ts
from .github import (GitHubClient, GitHubError, analyze_github_snapshot,
                     baseline_comparison, clear_learning_store,
                     default_cache_dir, default_learning_path,
                     SNAPSHOT_MAX_BYTES, fetch_github_snapshot,
                     load_learning_store,
                     normalize_snapshot, save_learning_store,
                     update_learning_store)
from .evaluate import evaluate
from .breadcrumbs import analyze_breadcrumbs, artifacts_from_snapshot
from .ai_breadcrumbs import analyze_ai_breadcrumbs
from .recon import ReconError, analyze_recon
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



def _print_github_report(report):
    print(report["guardrail"])
    subj = report["subject"] or {}
    print(f"subject={subj.get('type')}:{subj.get('name')} "
          f"repos={report['repos_analyzed']} "
          f"partial={report['partial']} truncated={report['truncated']}")
    for f in report["findings"]:
        print(f"\n[{f['id']}] ({f['label']}, tier={f['confidence_tier']}) "
              f"{f['statement']}")
        print("  competing (ordinary first): "
              + "; ".join(f["competing_explanations"][:3]))
        print("  would falsify: " + "; ".join(f["would_falsify"]))
    base = report.get("baseline")
    if base:
        print(f"\nBaseline: n={base['baseline_subjects']} subject(s), "
              f"calibration={base['calibration']}. {base['method']}.")
    print("\nSelf-attack: " + report["self_attack"]["strongest_attack"])


def _cmd_github(args, parser):
    learn_path = args.learn_store or str(default_learning_path())
    if args.clear_learning:
        cleared = clear_learning_store(learn_path)
        print("learning store cleared" if cleared
              else "no learning store to clear")
        return 0
    sources = [bool(args.username), bool(args.repo), bool(args.snapshot)]
    if sum(sources) != 1:
        parser.error("github needs exactly one of USERNAME, --repo "
                     "owner/name, or --snapshot FILE")
    if args.max_repos < 1 or args.enrich_max < 0 or args.cache_ttl < 0:
        parser.error("--max-repos >= 1, --enrich-max >= 0, "
                     "--cache-ttl >= 0 required")
    try:
        if args.snapshot:
            if os.path.getsize(args.snapshot) > SNAPSHOT_MAX_BYTES:
                print(f"error: snapshot exceeds {SNAPSHOT_MAX_BYTES} "
                      "byte offline size bound", file=sys.stderr)
                return 2
            with open(args.snapshot, encoding="utf-8") as fh:
                snapshot = normalize_snapshot(json.load(fh))
            if snapshot["errors"]:
                print("error: " + "; ".join(snapshot["errors"]),
                      file=sys.stderr)
                return 2
        else:
            client = GitHubClient(
                cache_dir=None if args.no_cache else
                (args.cache_dir or str(default_cache_dir())),
                cache_ttl=args.cache_ttl)
            snapshot = fetch_github_snapshot(
                username=args.username, repo=args.repo, client=client,
                max_repos=args.max_repos, enrich_max=args.enrich_max)
        if args.out_snapshot:
            with open(args.out_snapshot, "w", encoding="utf-8") as fh:
                json.dump(snapshot, fh, indent=2, allow_nan=False)
        confirmed = None
        if args.confirmed_labels:
            with open(args.confirmed_labels, encoding="utf-8") as fh:
                confirmed = json.load(fh)
            if not isinstance(confirmed, dict):
                print("error: confirmed labels must be a JSON object",
                      file=sys.stderr)
                return 2
        report = analyze_github_snapshot(snapshot)
        if snapshot.get("collection"):
            report["collection"] = snapshot["collection"]
        if not args.no_learn:
            store, store_error = load_learning_store(learn_path)
            if store_error:
                report["learning_store_error"] = store_error
                report["baseline"] = baseline_comparison(store, report)
            else:
                # Compare against prior baseline first, then learn.
                report["baseline"] = baseline_comparison(store, report)
                update_learning_store(store, report,
                                      confirmed_labels=confirmed)
                save_learning_store(learn_path, store)
                report["learning_updated"] = True
        if args.json:
            print(_strict_json(report))
        else:
            _print_github_report(report)
        return 0
    except GitHubError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: {exc.strerror or exc}", file=sys.stderr)
        return 2


def _collect_artifacts(snapshot, path):
    """Shared bounded collection for breadcrumbs/ai-breadcrumbs.
    Returns (artifacts, error_message_or_None). Symlink-contained,
    size-capped, never follows links out of the given root."""
    arts = []
    try:
        if snapshot:
            from pathlib import Path as _P
            snap = _P(snapshot)
            if snap.stat().st_size > SNAPSHOT_MAX_BYTES:
                return [], (f"snapshot exceeds {SNAPSHOT_MAX_BYTES} "
                            "byte offline size bound")
            with open(snap, "rb") as fh:
                raw = fh.read(SNAPSHOT_MAX_BYTES + 1)
            if len(raw) > SNAPSHOT_MAX_BYTES:
                return [], "snapshot exceeds size bound"
            arts += artifacts_from_snapshot(
                json.loads(raw.decode("utf-8")))
        if path:
            from pathlib import Path as _P
            root = _P(path).resolve()
            if not root.is_dir():
                return [], f"--path {path!r} is not a directory"
            suffixes = {".py", ".js", ".md", ".txt", ".json",
                        ".toml", ".yml", ".yaml", ".html",
                        ".css", ".sh", ".c", ".h"}
            visited = 0
            for dirpath, dirnames, filenames in os.walk(
                    root, followlinks=False):
                dirnames[:] = sorted(
                    d for d in dirnames
                    if not (_P(dirpath) / d).is_symlink())[:500]
                for name in sorted(filenames):
                    visited += 1
                    if visited > 5000 or len(arts) >= 5000:
                        break
                    f = _P(dirpath) / name
                    if f.suffix.lower() not in suffixes:
                        continue
                    try:
                        resolved = f.resolve()
                        if not resolved.is_relative_to(root):
                            continue  # symlink escape: contained
                        if not resolved.is_file():
                            continue
                        with open(resolved, "rb") as fh:
                            data = fh.read(200_001)
                        if len(data) > 200_000:
                            continue
                        arts.append({
                            "repo": root.name, "kind": "file",
                            "location": str(
                                resolved.relative_to(root)),
                            "text": data.decode(
                                "utf-8", errors="ignore")})
                    except OSError:
                        continue
                if visited > 5000 or len(arts) >= 5000:
                    break
    except (OSError, ValueError) as exc:
        return [], str(getattr(exc, "strerror", None) or exc)
    return arts, None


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
    gh = sub.add_parser("github", help="archaeology on any public "
                        "GitHub author/repo (public data only)")
    gh.add_argument("username", nargs="?", default=None)
    gh.add_argument("--repo", default=None, help="owner/name")
    gh.add_argument("--snapshot", default=None,
                    help="analyze a collected JSON snapshot offline "
                         "(zero network)")
    gh.add_argument("--out-snapshot", default=None,
                    help="write the collected snapshot JSON here")
    gh.add_argument("--max-repos", type=int, default=100)
    gh.add_argument("--enrich-max", type=int, default=20,
                    help="repos to enrich with commits/contents (0=off)")
    gh.add_argument("--cache-dir", default=None)
    gh.add_argument("--no-cache", action="store_true")
    gh.add_argument("--cache-ttl", type=int, default=3600)
    gh.add_argument("--learn-store", default=None,
                    help="counts-only learning store path")
    gh.add_argument("--no-learn", action="store_true",
                    help="do not read or update the learning store")
    gh.add_argument("--clear-learning", action="store_true",
                    help="delete the learning store and exit")
    gh.add_argument("--confirmed-labels", default=None,
                    help="JSON file of user-confirmed detector outcomes "
                         "{detector: {confirmed: n, refuted: n}}")
    gh.add_argument("--json", action="store_true")
    bc = sub.add_parser("breadcrumbs", help="accidental-breadcrumb forensics "
                        "on public artifacts (secrets redacted)")
    bc.add_argument("--snapshot", default=None, help="github snapshot JSON, offline")
    bc.add_argument("--path", default=None, help="local directory to scan (bounded)")
    bc.add_argument("--json", action="store_true")
    ab = sub.add_parser("ai-breadcrumbs", help="AI/human artifact "
                        "taxonomy: helpful vs nuisance vs forensic "
                        "(no authorship verdict, secrets redacted)")
    ab.add_argument("--snapshot", default=None, help="github snapshot JSON, offline")
    ab.add_argument("--path", default=None, help="local directory to scan (bounded)")
    ab.add_argument("--json", action="store_true")
    rc = sub.add_parser("recon", help="authorized recon intelligence "
                        "(offline snapshot default; explicit approved "
                        "scope; no exploitation/enumeration/bypass)")
    rc.add_argument("--snapshot", required=True,
                    help="recon snapshot JSON with scope.approved_assets")
    rc.add_argument("--live", action="store_true",
                    help="bounded live reads of exact approved assets "
                         "only (default: offline, zero network)")
    rc.add_argument("--testing", action="store_true",
                    help="behavioral repeat reads; still requires "
                         "per-asset testing_permission")
    rc.add_argument("--min-interval", type=float, default=1.0,
                    help="seconds between live requests (>= 0)")
    rc.add_argument("--max-requests", type=int, default=100)
    rc.add_argument("--json", action="store_true")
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
        if args.cmd == "github":
            return _cmd_github(args, p)
        if args.cmd in ("breadcrumbs", "ai-breadcrumbs"):
            arts, error = _collect_artifacts(args.snapshot, args.path)
            if error:
                print(f"error: {error}", file=sys.stderr)
                return 2
            if not arts:
                p.error(f"{args.cmd} needs --snapshot and/or "
                        "--path with artifacts")
            if args.cmd == "breadcrumbs":
                report = analyze_breadcrumbs(arts)
                if args.json:
                    print(_strict_json(report))
                else:
                    print(report["guardrail"])
                    print(f"artifacts={report['artifacts_scanned']} findings={len(report['findings'])} counts={report['counts_by_type']}")
                    for f in report["findings"][:100]:
                        print(f"[{f['id']}] {f['type']} {f['repo']} {f['location']}:{f['line']} hash={f['value_sha256_prefix']} (redacted)")
                return 0
            report = analyze_ai_breadcrumbs(arts)
            if args.json:
                print(_strict_json(report))
            else:
                print(report["guardrail"])
                print(f"artifacts={report['artifacts_scanned']} "
                      f"findings={len(report['findings'])} "
                      f"categories={report['counts_by_category']} "
                      f"taxonomy={report['counts_by_taxonomy_class']} "
                      f"dangerous={report['dangerous_count']} "
                      f"helpful_boost={report['helpful_boost_count']}")
                print("nuisance_score distribution (separate): "
                      f"{report['nuisance_score_distribution']}")
                print("forensic_value distribution (separate): "
                      f"{report['forensic_value_distribution']}")
                for f in report["findings"][:100]:
                    print(f"{f['category']}/{f['taxonomy_class']} "
                          f"{f['pattern_type']} {f['location']} "
                          f"freq={f['frequency']} "
                          f"nuisance={f['nuisance_score']} "
                          f"forensic={f['forensic_value']} "
                          f"risk={f['risk_severity']} "
                          f"reliability={f['reliability_rating']['tier']} "
                          f"[{f['evidence_label']}]")
                print("Recommendations (good breadcrumbs, intentional):")
                for r in report["recommendations"]:
                    mark = "present" if r["present_in_scan"] else "absent"
                    print(f"  [{mark}] {r['recommendation']}: "
                          f"{r['detail']}")
            return 0
        if args.cmd == "recon":
            if args.min_interval < 0 or args.max_requests < 0:
                p.error("--min-interval/--max-requests must be >= 0")
            try:
                from pathlib import Path as _P
                if _P(args.snapshot).stat().st_size > SNAPSHOT_MAX_BYTES:
                    print("error: snapshot exceeds size bound",
                          file=sys.stderr)
                    return 2
                with open(args.snapshot, encoding="utf-8") as fh:
                    snapshot = json.load(fh)
                report = analyze_recon(
                    snapshot, live=args.live, testing=args.testing,
                    min_interval=args.min_interval,
                    max_requests=args.max_requests)
            except (OSError, ValueError) as exc:
                print(f"error: {exc}", file=sys.stderr)
                return 2
            if args.json:
                print(_strict_json(report))
            else:
                print(report["guardrail"])
                print(f"mode={report['mode']} network_calls="
                      f"{report['network_calls']} assets="
                      f"{report['assets_inventoried']} observations="
                      f"{report['observations_analyzed']} findings="
                      f"{len(report['findings'])} scope_violations="
                      f"{len(report['scope_violations'])} "
                      f"denied_actions={len(report['denied_actions'])}")
                print("adjudication: " + ", ".join(
                    f"{k}={len(v)}" for k, v in
                    report["adjudication"].items()))
                for f in report["findings"][:100]:
                    print(f"[{f['id']}] {f['kind']} "
                          f"({f['adjudication']}, {f['label']}) "
                          f"{f['statement']}")
                    print("  metrics (separate): " + ", ".join(
                        f"{k}={v}" for k, v in f["metrics"].items()))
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
