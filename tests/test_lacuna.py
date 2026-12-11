import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lacuna.engine import analyze, ingest_lines, provenance_chain, verify_chain, LABELS
from lacuna.evaluate import evaluate
from lacuna.synthetic import generate


def run(records, **kw):
    ingested, errors = ingest_lines([json.dumps(r) for r in records])
    return analyze(ingested, errors, **kw)


class TestAbsence(unittest.TestCase):
    def test_sequence_gap(self):
        r = run([{"source": "a", "seq": 1, "ts": 0},
                 {"source": "a", "seq": 4, "ts": 10}])
        gaps = [f for f in r["findings"] if f["type"] == "sequence_gap"]
        self.assertEqual(gaps[0]["missing_seq"], [2, 3])
        self.assertFalse(gaps[0]["explainable"])

    def test_explainable_gap_not_suspicious(self):
        r = run([{"source": "a", "seq": 1, "ts": 0},
                 {"source": "a", "seq": 4, "ts": 10}],
                explainable_windows=[{"start": 0, "end": 20, "reason": "rotation"}])
        gap = [f for f in r["findings"] if f["type"] == "sequence_gap"][0]
        self.assertTrue(gap["explainable"])
        self.assertEqual(gap["cause_label"], "plausible_explanation")

    def test_heartbeat_gap(self):
        recs = [{"source": "m", "seq": i, "ts": t, "kind": "heartbeat"}
                for i, t in enumerate([0, 60, 300], 1)]
        r = run(recs, heartbeat_interval=60)
        self.assertTrue(any(f["type"] == "heartbeat_gap" for f in r["findings"]))

    def test_no_gap_no_finding(self):
        r = run([{"source": "a", "seq": i, "ts": i} for i in range(1, 6)])
        self.assertEqual(r["findings"], [])


class TestContradiction(unittest.TestCase):
    def test_state_contradiction(self):
        r = run([{"source": "api", "seq": 1, "ts": 0, "event_id": "x",
                  "kind": "transaction", "state": "committed"},
                 {"source": "db", "seq": 1, "ts": 1, "event_id": "x",
                  "kind": "transaction", "state": "rolled_back"}])
        self.assertTrue(any(f["type"] == "state_contradiction" for f in r["findings"]))

    def test_order_contradiction_needs_disjoint_intervals(self):
        recs = [{"source": "a", "seq": 1, "ts": 100, "event_id": "first"},
                {"source": "b", "seq": 1, "ts": 0, "event_id": "second",
                 "after": "first"}]
        # huge skew bound: intervals overlap, must NOT claim contradiction
        r = run(recs, skew={"a": 1000, "b": 1000})
        self.assertFalse(any(f["type"] == "order_contradiction" for f in r["findings"]))
        # tight bound: disjoint wrong order -> contradiction
        r2 = run(recs, skew={"a": 1, "b": 1})
        self.assertTrue(any(f["type"] == "order_contradiction" for f in r2["findings"]))

    def test_duplicate_seq_conflict(self):
        r = run([{"source": "a", "seq": 1, "ts": 0, "state": "x"},
                 {"source": "a", "seq": 1, "ts": 0, "state": "y"}])
        self.assertTrue(any(f["type"] == "duplicate_seq_conflict" for f in r["findings"]))


class TestEpistemology(unittest.TestCase):
    def test_labels_and_no_verdict(self):
        records, truth = generate()
        r = run(records, heartbeat_interval=60,
                explainable_windows=truth["explainable_windows"])
        self.assertIsNone(r["verdict"])
        for c in r["conclusions"]:
            self.assertIn(c["label"], LABELS)
            self.assertIsNone(c["verdict"])
            self.assertTrue(c["competing_explanations"])
            self.assertTrue(c["would_falsify"])
            self.assertNotIn("probability", c)

    def test_self_attack_covers_conclusions(self):
        r = run([{"source": "a", "seq": 1, "ts": 0},
                 {"source": "a", "seq": 9, "ts": 1}])
        self.assertEqual(len(r["self_attack"]["attacks"]), len(r["conclusions"]))


class TestProvenance(unittest.TestCase):
    def test_chain_verifies_and_tamper_detected(self):
        ingested, _ = ingest_lines(['{"source":"a","seq":1,"ts":0}',
                                    '{"source":"a","seq":2,"ts":1}'])
        chain = provenance_chain(ingested, [{"step": "ingest"}])
        self.assertTrue(verify_chain(chain, ingested)["valid"])
        tampered = [dict(r) for r in ingested]
        tampered[0]["seq"] = 99
        self.assertFalse(verify_chain(chain, tampered)["valid"])
        broken = [dict(c) for c in chain]
        broken[1]["prev"] = "f" * 64
        self.assertFalse(verify_chain(broken, ingested)["valid"])


class TestAdversarialInput(unittest.TestCase):
    def test_malformed_and_empty(self):
        ingested, errors = ingest_lines(["not json", "[1,2]", "", '{"source":"a"}'])
        self.assertEqual(len(errors), 2)
        r = analyze(ingested, errors)
        self.assertEqual(r["records"], 1)
        r0 = analyze([], [])
        self.assertEqual(r0["findings"], [])
        self.assertTrue(r0["provenance"]["verification"]["valid"])

    def test_bad_types_do_not_crash(self):
        r = run([{"source": "a", "seq": "one", "ts": "never"},
                 {"source": None, "seq": True, "ts": float("nan") if False else None},
                 {"seq": 1, "ts": "2026-01-01T00:00:00Z"}])
        self.assertIsNone(r["verdict"])

    def test_extreme_skew(self):
        r = run([{"source": "a", "seq": 1, "ts": 0}],
                skew={"a": 10**9})
        self.assertEqual(r["timeline"][0]["interval"], [-10**9, 10**9])


class TestSyntheticEvaluation(unittest.TestCase):
    def test_evaluation_honest_numbers(self):
        result = evaluate(range(5))
        self.assertEqual(result["explainable_gap_records_flagged_suspicious"], 0)
        self.assertGreater(result["unexplained_sequence_gap_detection"]["recall"], 0.9)
        self.assertIn("Synthetic only", result["method"])


if __name__ == "__main__":
    unittest.main()


class TestReviewDefects(unittest.TestCase):
    def test_huge_seq_gap_bounded(self):
        import time
        start = time.time()
        r = run([{"source": "a", "seq": 1, "ts": 0},
                 {"source": "a", "seq": 10**9, "ts": 10}])
        self.assertLess(time.time() - start, 5)
        gap = [f for f in r["findings"] if f["type"] == "sequence_gap"][0]
        self.assertEqual(gap["missing_count"], 10**9 - 2)
        self.assertEqual(gap["missing_range"], [2, 10**9 - 1])
        self.assertLessEqual(len(gap["missing_seq"]), 100)
        self.assertTrue(gap["missing_seq_truncated"])
        json.dumps(r, allow_nan=False)

    def test_explainable_window_semantics(self):
        base = [{"source": "a", "seq": 1, "ts": 0},
                {"source": "a", "seq": 4, "ts": 10}]
        def gap(windows):
            r = run(base, explainable_windows=windows)
            return [f for f in r["findings"] if f["type"] == "sequence_gap"][0]
        # window covering missing middle only -> explainable
        self.assertTrue(gap([{"start": 4, "end": 6}])["explainable"])
        # window covering only next record, not missing period -> not
        self.assertFalse(gap([{"start": 10, "end": 20}])["explainable"])
        # window covering only previous record -> not
        self.assertFalse(gap([{"start": -20, "end": 0}])["explainable"])
        # no window -> not
        self.assertFalse(gap([])["explainable"])

    def test_heartbeat_window_middle_covered(self):
        recs = [{"source": "m", "seq": i, "ts": t, "kind": "heartbeat"}
                for i, t in enumerate([0, 60, 300], 1)]
        r = run(recs, heartbeat_interval=60,
                explainable_windows=[{"start": 100, "end": 200}])
        hb = [f for f in r["findings"] if f["type"] == "heartbeat_gap"][0]
        self.assertTrue(hb["explainable"])
        r2 = run(recs, heartbeat_interval=60,
                 explainable_windows=[{"start": 300, "end": 400}])
        hb2 = [f for f in r2["findings"] if f["type"] == "heartbeat_gap"][0]
        self.assertFalse(hb2["explainable"])

    def test_adversarial_types_never_crash(self):
        ingested, errors = ingest_lines([
            '{"source":["x"],"seq":[1],"ts":{},"event_id":{"a":1},'
            '"state":["s"],"kind":{"k":1},"after":["e"]}',
            '{"source":"a","seq":1.5,"ts":0}',
            '{"source":"a","seq":2.0,"ts":1}',
            '{"source":"a","seq":"3","ts":2}',
            '{"source":"a","seq":true,"ts":3}',
            '{"source":"a","seq":4,"ts":NaN}',
            '{"source":"a","seq":5,"ts":Infinity}',
        ])
        self.assertTrue(errors)
        r = analyze(ingested, errors, skew={"a": "nan", "b": [1]},
                    heartbeat_interval="soon",
                    explainable_windows=[{"start": "x"}, "junk",
                                         {"start": 10, "end": 1}])
        json.dumps(r, allow_nan=False)
        self.assertIsNone(r["verdict"])
        # integral float seq coerced
        self.assertIn(2, [t["seq"] for t in r["timeline"]])

    def test_direct_analyze_adversarial(self):
        r = analyze([{"source": ["x"], "seq": {"a": 1}, "event_id": ["e"],
                      "state": ["s"], "after": {"x": 1}, "ts": float("nan")}],
                    skew=[1, 2], heartbeat_interval=float("inf"),
                    explainable_windows="junk")
        json.dumps(r, allow_nan=False)

    def test_string_numeric_params_coerced(self):
        r = run([{"source": "m", "seq": 1, "ts": 0, "kind": "heartbeat"},
                 {"source": "m", "seq": 2, "ts": 300, "kind": "heartbeat"}],
                heartbeat_interval="60", skew={"m": "5"})
        self.assertTrue(any(f["type"] == "heartbeat_gap" for f in r["findings"]))

    def test_chain_truncation_and_extra(self):
        ingested, _ = ingest_lines(['{"source":"a","seq":1,"ts":0}',
                                    '{"source":"a","seq":2,"ts":1}'])
        steps = [{"step": "ingest"}]
        chain = provenance_chain(ingested, steps)
        head = chain[-1]["hash"]
        self.assertTrue(verify_chain(chain, ingested, steps,
                                     expected_head=head,
                                     expected_entries=len(chain))["valid"])
        # truncated: drop last entry
        self.assertFalse(verify_chain(chain[:-1], ingested, steps)["valid"])
        self.assertFalse(verify_chain(chain[:-1], expected_head=head)["valid"])
        self.assertFalse(verify_chain(chain[:-1],
                                      expected_entries=len(chain))["valid"])
        # extra record supplied beyond chain
        extra, _ = ingest_lines(['{"source":"a","seq":3,"ts":2}'])
        self.assertFalse(verify_chain(chain, ingested + extra, steps)["valid"])
        # empty chain with records invalid
        self.assertFalse(verify_chain([], ingested)["valid"])
        # unanchored verification says truncation not checked
        result = verify_chain(chain)
        self.assertTrue(result["valid"])
        self.assertIn("not_checked", result["truncation_check"])

    def test_chain_underscore_tamper_detected(self):
        ingested, _ = ingest_lines(['{"source":"a","seq":1,"ts":0,"_note":"orig"}'])
        chain = provenance_chain(ingested)
        tampered = [dict(ingested[0], _note="forged")]
        self.assertFalse(verify_chain(chain, tampered)["valid"])

    def test_lifecycle_not_contradiction(self):
        r = run([{"source": "api", "seq": 1, "ts": 0, "event_id": "x",
                  "kind": "job", "state": "started"},
                 {"source": "api", "seq": 2, "ts": 5, "event_id": "x",
                  "kind": "job", "state": "finished"}])
        types = [f["type"] for f in r["findings"]]
        self.assertIn("lifecycle_progression", types)
        self.assertNotIn("state_contradiction", types)
        c = [c for c in r["conclusions"]
             if c["label"] == "plausible_explanation"][0]
        self.assertEqual(c["confidence_tier"], "moderate")

    def test_same_source_same_seq_conflict_is_contradiction(self):
        r = run([{"source": "api", "seq": 1, "ts": 0, "event_id": "x",
                  "state": "started"},
                 {"source": "api", "seq": 1, "ts": 0, "event_id": "x",
                  "state": "finished"}])
        self.assertTrue(any(f["type"] == "state_contradiction"
                            for f in r["findings"]))

    def test_evaluate_seeds_validation_and_dynamic_method(self):
        with self.assertRaises(ValueError):
            evaluate(range(0))
        result = evaluate(range(3))
        self.assertIn("3 synthetic seed", result["method"])
        self.assertIn("heartbeat", result["method"])
        self.assertIn("Not scored", result["method"])

    def test_self_attack_real_downgrade(self):
        from lacuna.engine import apply_self_attack
        report = {"conclusions": [
            {"id": "C1", "label": "plausible_explanation",
             "confidence_tier": "weak", "evidence": [{"x": 1}],
             "would_falsify": ["anything"]},
            {"id": "C2", "label": "plausible_explanation",
             "confidence_tier": "moderate", "evidence": [{"x": 1}],
             "would_falsify": ["anything"]},
        ]}
        apply_self_attack(report)
        self.assertEqual(report["conclusions"][0]["label"],
                         "insufficient_or_contradictory")
        self.assertEqual(report["conclusions"][0]["original_label"],
                         "plausible_explanation")
        self.assertEqual(report["conclusions"][1]["label"],
                         "plausible_explanation")

    def test_naive_iso_assumed_utc_and_timeline_warning(self):
        r = run([{"source": "a", "seq": 1, "ts": "2026-01-01T00:00:00"},
                 {"source": "a", "seq": 2, "ts": "2026-01-01T00:00:00Z"}])
        self.assertEqual(r["timeline"][0]["reported_ts"],
                         r["timeline"][1]["reported_ts"])
        self.assertIn("NOT established event order",
                      r["timeline_order_warning"])

    def test_cli_clean_errors(self):
        from lacuna.cli import main
        self.assertEqual(main(["analyze", "/nonexistent/nope.jsonl"]), 2)
        with self.assertRaises(SystemExit):
            main(["analyze", "x.jsonl", "--skew", "api=banana"])
        with self.assertRaises(SystemExit):
            main(["evaluate", "--seeds", "0"])

    def test_cli_explainable_window_option(self):
        import tempfile, os
        from lacuna.cli import main
        with tempfile.NamedTemporaryFile("w", suffix=".jsonl",
                                         delete=False) as fh:
            fh.write('{"source":"a","seq":1,"ts":0}\n')
            fh.write('{"source":"a","seq":4,"ts":10}\n')
            path = fh.name
        try:
            self.assertEqual(
                main(["analyze", path, "--explainable-window",
                      "4:6:rotation", "--json"]), 0)
        finally:
            os.unlink(path)


class TestFuzzProperty(unittest.TestCase):
    """Seeded stdlib fuzz/property-style adversarial inputs: analyze must
    never crash, output must be strict JSON, verdict always None, labels
    always valid, missing_seq always bounded."""

    def test_seeded_fuzz(self):
        import random
        from lacuna.engine import LABELS as L, MAX_MISSING_SEQ_LISTED
        rng = random.Random(20261211)
        junk = [None, True, 0, 1, -5, 1.5, 2.0, 10**12, "a", "heartbeat",
                "", [], [1], {}, {"x": 1}, float("nan"), float("inf")]
        for trial in range(300):
            recs = []
            for _ in range(rng.randrange(0, 12)):
                rec = {}
                for field in ("source", "seq", "ts", "event_id", "kind",
                              "state", "after"):
                    if rng.random() < 0.8:
                        rec[field] = rng.choice(junk)
                recs.append(rec)
            lines = [json.dumps(r, default=str) if rng.random() < 0.5
                     else rng.choice(["junk", "[1]", "{}", ""])
                     for r in recs]
            ingested, errors = ingest_lines(lines)
            r = analyze(ingested, errors,
                        skew=rng.choice([None, {}, {"a": "x"}, {"a": -1},
                                         {"a": float("nan")}]),
                        heartbeat_interval=rng.choice([None, 60, "60", -1,
                                                       "x"]),
                        explainable_windows=rng.choice(
                            [(), [{"start": 0, "end": 10}], ["junk"],
                             [{"start": 5, "end": 1}]]))
            json.dumps(r, allow_nan=False)
            self.assertIsNone(r["verdict"])
            for c in r["conclusions"]:
                self.assertIn(c["label"], L)
            for f in r["findings"]:
                if f["type"] == "sequence_gap":
                    self.assertLessEqual(len(f["missing_seq"]),
                                         MAX_MISSING_SEQ_LISTED)
                    self.assertEqual(f["missing_count"],
                                     f["missing_range"][1]
                                     - f["missing_range"][0] + 1)
            self.assertTrue(r["provenance"]["verification"]["valid"])

    def test_property_no_gap_when_contiguous(self):
        import random
        rng = random.Random(7)
        for _ in range(50):
            start = rng.randrange(-100, 100)
            n = rng.randrange(1, 30)
            recs = [{"source": "a", "seq": start + i, "ts": i}
                    for i in range(n)]
            rng.shuffle(recs)
            r = run(recs)
            self.assertFalse(any(f["type"] == "sequence_gap"
                                 for f in r["findings"]))

    def test_property_gap_count_exact(self):
        import random
        rng = random.Random(11)
        for _ in range(50):
            a = rng.randrange(0, 10**6)
            missing = rng.randrange(1, 10**6)
            b = a + missing + 1
            r = run([{"source": "a", "seq": a, "ts": 0},
                     {"source": "a", "seq": b, "ts": 1}])
            gap = [f for f in r["findings"]
                   if f["type"] == "sequence_gap"][0]
            self.assertEqual(gap["missing_count"], missing)


class TestReReviewDefects(unittest.TestCase):
    """Re-review: deep nesting, extreme finite overflow, seq inf."""

    @staticmethod
    def _nested(depth):
        root = cur = []
        for _ in range(depth):
            nxt = []
            cur.append(nxt)
            cur = nxt
        return root

    def test_deep_json_line_recorded_not_crash(self):
        deep = '{"source":"a","x":' + "[" * 2000 + "]" * 2000 + "}"
        ingested, errors = ingest_lines(
            [deep, '{"source":"a","seq":1,"ts":0}'])
        # over-deep field nulled + recorded; record and good line survive
        self.assertEqual(len(ingested), 2)
        self.assertIsNone(ingested[0]["x"])
        self.assertTrue(any("nested" in e["error"] for e in errors))
        # nesting deep enough to break the JSON parser itself: recorded
        # ingest error, line skipped, never a crash
        ingested2, errors2 = ingest_lines(
            ['{"x":' + "[" * 10000 + "]" * 10000 + "}"])
        self.assertEqual(ingested2, [])
        self.assertTrue(any("nested" in e["error"] for e in errors2))
        r = analyze(ingested, errors)
        json.dumps(r, allow_nan=False)

    def test_deep_nested_list_direct_analyze(self):
        r = analyze([{"source": "a", "seq": 1, "ts": 0,
                      "x": self._nested(2000)}])
        self.assertTrue(any(e.get("field") == "x"
                            and "nested" in e["error"]
                            for e in r["ingest_errors"]))
        json.dumps(r, allow_nan=False)
        self.assertTrue(r["provenance"]["verification"]["valid"])

    def test_deep_nesting_cli_clean(self):
        import tempfile, os
        from lacuna.cli import main
        with tempfile.NamedTemporaryFile("w", suffix=".jsonl",
                                         delete=False) as fh:
            fh.write('{"source":"a","x":' + "[" * 2000 + "]" * 2000 + "}\n")
            fh.write('{"source":"a","seq":1,"ts":0}\n')
            path = fh.name
        try:
            self.assertEqual(main(["analyze", path, "--json"]), 0)
        finally:
            os.unlink(path)

    def test_self_referential_direct_analyze(self):
        cyc = []
        cyc.append(cyc)
        r = analyze([{"source": "a", "seq": 1, "ts": 0, "x": cyc}])
        json.dumps(r, allow_nan=False)

    def test_extreme_finite_interval_overflow(self):
        r = analyze([{"source": "a", "seq": 1, "ts": 1e308}],
                    skew={"a": 1e308})
        self.assertIsNone(r["timeline"][0]["interval"])
        self.assertTrue(any(e.get("field") == "interval"
                            for e in r["ingest_errors"]))
        json.dumps(r, allow_nan=False)  # strict-JSON serializable
        # negative side too
        r2 = analyze([{"source": "a", "seq": 1, "ts": -1e308}],
                     skew={"a": 1e308})
        self.assertIsNone(r2["timeline"][0]["interval"])
        json.dumps(r2, allow_nan=False)

    def test_heartbeat_extreme_overflow_strict_json(self):
        r = analyze(
            [{"source": "m", "seq": 1, "ts": -1e308, "kind": "heartbeat"},
             {"source": "m", "seq": 2, "ts": 1e308, "kind": "heartbeat"}],
            heartbeat_interval=60)
        hb = [f for f in r["findings"] if f["type"] == "heartbeat_gap"][0]
        self.assertIsNone(hb["gap_seconds"])
        self.assertIsNone(hb["expected_missing"])
        json.dumps(r, allow_nan=False)

    def test_seq_inf_recorded_like_ts_inf(self):
        ingested, errors = ingest_lines(
            ['{"source":"a","seq":1e999,"ts":0}',
             '{"source":"a","seq":2,"ts":1e999}'])
        fields = {e.get("field") for e in errors}
        self.assertIn("seq", fields)
        self.assertIn("ts", fields)
        r = analyze([{"source": "a", "seq": float("inf"), "ts": 0},
                     {"source": "a", "seq": float("nan"), "ts": 1}])
        self.assertEqual(
            len([e for e in r["ingest_errors"]
                 if e.get("field") == "seq"]), 2)
        json.dumps(r, allow_nan=False)

    def test_huge_int_ts_and_params_recorded_not_crash(self):
        r = analyze([{"source": "a", "seq": 1, "ts": 10**400}],
                    skew={"a": 10**400}, heartbeat_interval=10**400)
        fields = {e.get("field") for e in r["ingest_errors"]}
        self.assertIn("ts", fields)
        self.assertIn("skew", fields)
        self.assertIn("heartbeat_interval", fields)
        json.dumps(r, allow_nan=False)
