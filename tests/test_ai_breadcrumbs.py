import io, json, sys, tempfile, unittest
from contextlib import redirect_stdout
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))
from lacuna.ai_breadcrumbs import (PATTERN_INFO, TAXONOMY,
    analyze_ai_breadcrumbs, compare_ai_breadcrumb_baselines)

RICH = [
    {"artifact_id": "util", "kind": "python", "location": "src/util.py",
     "text": "def helper(x):\n    return x + 1\n"},
    {"artifact_id": "main", "kind": "python", "location": "src/main.py",
     "text": (
        "Certainly! Here is the implementation\n"
        "Your task is to implement this. As per your instructions:\n"
        "from util import helper, nonexistent_fn\n"
        "import util\nimport os\n"
        "# Initialize the variable\n"
        "# This function handles the data\n"
        "x = util.missing_call(1)\n"
        "y = invented_function(2)\n"
        "# TODO: placeholder for foo at example.com, John Doe\n"
        "raise Exception('Error')\n"
        "data1 = data2 = data3 = data4 = 0\n"
        "result_value = temp_item = output_data = input_value = 1\n"
        "snake_one = snake_two = snake_three = 1\n"
        "camelOne = camelTwo = camelThree = 1\n"
        "if False:\n    pass\n"
        "password = 'hunter2secret'\n"
        "# here be dragons, works on my machine lol\n")},
    {"artifact_id": "gen", "kind": "python", "location": "src/gen.py",
     "text": ("# @generated do not edit\n"
              "# sha256: " + "a" * 64 + " ADR-12 reviewed-by: team\n"
              "# Limitations: not verified, UNTESTED. Assumptions: none\n"
              "# Why: we chose this; tradeoff recorded\n"
              "def test_regression_old_bug():\n    assert fix() == 1\n"
              "schema_version = 3\nseed = 42  # reproducible\n")},
    {"artifact_id": "defensive", "kind": "python",
     "location": "src/defensive.py",
     "text": "\n".join(
         ["def f(x):", "    try:", "        assert x is not None",
          "        if not isinstance(x, int):",
          "            raise ValueError('x')",
          "        if x is None:", "            raise TypeError('x')",
          "    except Exception:", "        raise",
          "    return x"])},
    {"artifact_id": "over", "kind": "python", "location": "src/over.py",
     "text": ("class UserFactory:\n    pass\n"
              "class DataManager:\n    pass\n"
              "class AbstractHandler:\n    pass\n"
              "class ThingWrapper(ABC):\n    pass\n")},
    {"artifact_id": "boiler", "kind": "text", "location": "notes.txt",
     "text": ("the same substantive boilerplate line here\n" * 4)},
    {"artifact_id": "tests", "kind": "python",
     "location": "tests/test_weak.py",
     "text": ("def test_one():\n    assert True\n"
              "def test_two():\n    x = 1\n"
              "def test_three():\n    assertEqual(1, 1)\n")},
    {"artifact_id": "uniform", "kind": "python",
     "location": "src/uniform.py",
     "text": "".join(f"def fn{i}(x):\n    y = x + {i}\n    return y\n"
                     for i in range(5))},
    {"artifact_id": "deps", "kind": "python", "location": "src/deps.py",
     "text": "\n".join(f"import mod{i}" for i in range(16)) + "\n"},
]

REQUIRED = {"artifact_id", "category", "location", "observed_pattern",
            "frequency", "scope", "nuisance_score", "forensic_value",
            "alternative_explanations", "confidence", "corroboration",
            "limitations", "taxonomy_class", "reliability_rating",
            "dangerous", "risk_severity", "security_privacy_risk",
            "establishes", "suggests", "maintenance_provenance_value",
            "helpful_boost"}


def keys_recursive(obj):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield k
            yield from keys_recursive(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from keys_recursive(v)


class AiBreadcrumbTests(unittest.TestCase):
    def setUp(self):
        self.r = analyze_ai_breadcrumbs(RICH)
        self.by_pattern = {}
        for f in self.r["findings"]:
            self.by_pattern.setdefault(f["pattern_type"], f)

    def test_schema_and_categories(self):
        self.assertIsNone(self.r["verdict"])
        json.dumps(self.r, allow_nan=False)
        for f in self.r["findings"]:
            self.assertTrue(REQUIRED <= set(f), f)
            self.assertIn(f["category"],
                          ("helpful", "nuisance", "forensic"))
            self.assertIn("ordinary", f["alternative_explanations"][0])
            self.assertEqual(f["label"], "directly_present")
            self.assertEqual(f["interpretation_label"],
                             "plausible_explanation")
        for cat in ("helpful", "nuisance", "forensic"):
            self.assertGreater(self.r["counts_by_category"][cat], 0)

    def test_pattern_coverage(self):
        for pattern in [
                "unresolved_reference",
                "excessive_defensive_programming",
                "overengineering_signal", "generic_comment_or_docstring",
                "repetitive_naming", "boilerplate_repetition",
                "todo_placeholder", "weak_test_assertions",
                "inconsistent_conventions", "dead_code_signal",
                "generic_error_message", "uniform_structure",
                "conversational_residue", "prompt_instruction_residue",
                "placeholder_synthetic_data", "dependency_sprawl_signal",
                "generated_file_header", "provenance_record",
                "explicit_uncertainty", "dangerous_disclosure",
                "personality_residue", "decision_comment",
                "regression_test_record", "schema_record",
                "reproducible_metadata"]:
            self.assertIn(pattern, self.by_pattern, pattern)
        self.assertEqual(set(PATTERN_INFO), set(TAXONOMY))

    def test_unresolved_is_not_proof(self):
        f = self.by_pattern["unresolved_reference"]
        self.assertIn("not proof", f["observed_pattern"])
        self.assertIn("util.nonexistent_fn", f["examples"])
        self.assertIn("util.missing_call", f["examples"])

    def test_scores_never_collapsed(self):
        keys = set(keys_recursive(self.r))
        for forbidden in ("combined_score", "total_score",
                          "overall_score", "score"):
            self.assertNotIn(forbidden, keys)
        self.assertIn("nuisance_score_distribution", self.r)
        self.assertIn("forensic_value_distribution", self.r)
        helpful = self.by_pattern["provenance_record"]
        self.assertEqual(helpful["nuisance_score"], 0)
        self.assertGreater(helpful["forensic_value"], 0)
        self.assertTrue(any(f["nuisance_score"] != f["forensic_value"]
                            for f in self.r["findings"]))

    def test_no_authorship_verdict_or_detector_score(self):
        keys = " ".join(keys_recursive(self.r)).lower()
        for forbidden in ("ai_probability", "detector", "authorship_score",
                          "authorship_verdict", "ai_generated",
                          "identity_attribution", "probability"):
            self.assertNotIn(forbidden, keys)
        blob = json.dumps(self.r).lower()
        for forbidden in ("probability of ai", "detector score",
                          "ai-authorship score", "likely ai-generated",
                          "written by ai"):
            self.assertNotIn(forbidden, blob)

    def test_taxonomy_classes_and_reliability(self):
        for cls in ("accidental_disclosure", "behavioral",
                    "deliberate_provenance", "personality"):
            self.assertGreater(
                self.r["counts_by_taxonomy_class"][cls], 0, cls)
        for f in self.r["findings"]:
            rel = f["reliability_rating"]
            self.assertIn(rel["tier"], ("low", "medium", "high"))
            self.assertIn("not an authorship", rel["scope"])
            self.assertTrue(rel["basis"])
        behavioral = self.by_pattern["generic_comment_or_docstring"]
        self.assertEqual(behavioral["taxonomy_class"], "behavioral")
        self.assertIn("not identity", behavioral["reliability_rating"]
                      ["basis"])

    def test_dangerous_redaction_and_severity(self):
        f = self.by_pattern["dangerous_disclosure"]
        self.assertTrue(f["dangerous"])
        self.assertEqual(f["risk_severity"], "high")
        self.assertIn("redacted", f["security_privacy_risk"])
        self.assertGreaterEqual(self.r["dangerous_count"], 1)
        self.assertNotIn("hunter2secret", json.dumps(self.r))

    def test_personality_is_not_identity(self):
        f = self.by_pattern["personality_residue"]
        self.assertEqual(f["taxonomy_class"], "personality")
        self.assertEqual(f["reliability_rating"]["tier"], "low")
        self.assertIn("never identity", f["suggests"])
        self.assertIn("personality != identity", self.r["guardrail"])
        self.assertIn("pattern != proof", self.r["guardrail"])

    def test_helpful_boost_and_maintenance_value(self):
        for pattern in ("decision_comment", "regression_test_record",
                        "schema_record", "reproducible_metadata",
                        "provenance_record", "explicit_uncertainty"):
            f = self.by_pattern[pattern]
            self.assertTrue(f["helpful_boost"], pattern)
            self.assertGreaterEqual(f["maintenance_provenance_value"], 2)
            self.assertEqual(f["category"], "helpful")
        self.assertGreater(self.r["helpful_boost_count"], 0)
        # Boost is separate from nuisance/forensic, not merged in.
        f = self.by_pattern["decision_comment"]
        self.assertEqual(f["nuisance_score"], 0)

    def test_establishes_vs_suggests_separation(self):
        for f in self.r["findings"]:
            self.assertTrue(f["establishes"])
            self.assertTrue(f["suggests"])
            self.assertNotEqual(f["establishes"], f["suggests"])
            self.assertIn(f["risk_severity"],
                          ("none", "low", "medium", "high"))
            self.assertTrue(f["security_privacy_risk"])

    def test_recommendations_present(self):
        recs = {r["recommendation"]: r for r in self.r["recommendations"]}
        for name in ("architecture_decision_record",
                     "decision_comments_why", "regression_tests",
                     "schemas", "stated_assumptions",
                     "reproducible_metadata", "review_records"):
            self.assertIn(name, recs)
            self.assertTrue(recs[name]["detail"])
        self.assertTrue(recs["decision_comments_why"]["present_in_scan"])
        empty = analyze_ai_breadcrumbs(
            [{"location": "a.txt", "text": "plain text\n"}])
        self.assertEqual(len(empty["recommendations"]), 7)
        self.assertFalse(any(r["present_in_scan"]
                             for r in empty["recommendations"]))

    def test_stylistic_never_promoted_to_provenance(self):
        plain = analyze_ai_breadcrumbs([{
            "location": "a.py", "kind": "python",
            "text": "# Initialize the variable\nx = 1\n"}])
        f = plain["findings"][0]
        self.assertEqual(f["evidence_label"],
                         "stylistic_only_not_provenance")
        self.assertFalse(f["provenance_evidence"])
        corroborated = analyze_ai_breadcrumbs([{
            "location": "a.py", "kind": "python",
            "corroboration": "review record PR #9 checked by human",
            "text": ("# Initialize the variable\n"
                     "# sha256: " + "b" * 64 + "\nx = 1\n")}])
        stylistic = [x for x in corroborated["findings"]
                     if x["evidence_class"] == "stylistic"]
        self.assertTrue(stylistic)
        for x in stylistic:
            self.assertFalse(x["provenance_evidence"])
            self.assertEqual(
                x["evidence_label"],
                "stylistic_corroborated_not_provenance")
            self.assertTrue(x["corroboration"])
        provenance = [x for x in corroborated["findings"]
                      if x["pattern_type"] == "provenance_record"]
        self.assertTrue(provenance[0]["provenance_evidence"])

    def test_redaction_text_and_metadata(self):
        secret = "hunter2secret"
        r = analyze_ai_breadcrumbs([{
            "artifact_id": f"id-{secret} AKIAIOSFODNN7EXAMPLE",
            "kind": f"password={secret}",
            "location": f"/home/alice99/x.py token={secret}",
            "corroboration": f"checked password={secret}",
            "text": (f"password = '{secret}'\n"
                     "Authorization: Bearer abcdefgh12345678\n"
                     "host db1.internal\n# TODO foo\n")}])
        blob = json.dumps(r)
        for value in (secret, "abcdefgh12345678", "alice99",
                      "AKIAIOSFODNN7EXAMPLE", "db1.internal"):
            self.assertNotIn(value, blob)
        self.assertIn("dangerous_disclosure", r["counts_by_pattern"])

    def test_secret_only_in_metadata_fields_redacted(self):
        # Regression (review 223e2b8): secret in location /
        # artifact_id / corroboration only, never in text.
        secret = "hunter2secret"
        for art in (
                {"location": f"{secret}.py", "text": "# TODO x\n"},
                {"artifact_id": secret, "location": "a.py",
                 "text": "# TODO x\n"},
                {"location": "a.py",
                 "corroboration": [f"{secret} signed commit"],
                 "text": "# TODO x\n"}):
            r = analyze_ai_breadcrumbs([art])
            self.assertNotIn(secret, json.dumps(r), art)

    def test_aws_and_jwt_dangerous(self):
        jwt = ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
               "eyJzdWIiOiIxMjM0NTY3ODkwIn0."
               "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U")
        aws_secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        for text, value in (
                (f"AWS_SECRET_ACCESS_KEY={aws_secret}\n", aws_secret),
                ("ASIA" "IOSFODNN7EXAMPLE\n", "ASIA" "IOSFODNN7EXAMPLE"),
                (jwt + "\n", jwt)):
            r = analyze_ai_breadcrumbs(
                [{"location": ".env", "text": text}])
            self.assertIn("dangerous_disclosure",
                          r["counts_by_pattern"], text)
            self.assertNotIn(value, json.dumps(r))

    def test_malformed_and_huge_bounded(self):
        r = analyze_ai_breadcrumbs(
            [None, 42, {"text": 5}, {"text": None},
             {"location": "a.txt", "text": ""}])
        self.assertEqual(r["findings"], [])
        json.dumps(r, allow_nan=False)
        self.assertEqual(analyze_ai_breadcrumbs("junk")["findings"], [])
        self.assertEqual(analyze_ai_breadcrumbs(None)["findings"], [])
        huge = analyze_ai_breadcrumbs(
            [{"location": f"f{i}.txt", "text": "TODO foo\n" * 100}
             for i in range(6000)]
            + [{"location": "big.txt", "text": "x" * 2_000_000}])
        self.assertLessEqual(huge["artifacts_scanned"], 5000)
        self.assertTrue(huge["truncated"])
        self.assertLessEqual(len(huge["findings"]), 2000)
        json.dumps(huge, allow_nan=False)

    def test_baseline_comparison_descriptive_only(self):
        base = analyze_ai_breadcrumbs(
            [{"location": "a.txt", "text": "plain\n" * 100}])
        subj = analyze_ai_breadcrumbs(
            [{"location": "a.txt", "text": "TODO foo\n" * 10}])
        cmp = compare_ai_breadcrumb_baselines(base, subj)
        self.assertIsNone(cmp["verdict"])
        self.assertNotIn("combined", json.dumps(cmp).lower()
                         .replace("never combined", ""))
        rows = {r["pattern_type"]: r for r in cmp["rows"]}
        self.assertIn("todo_placeholder", rows)
        self.assertIsNone(
            rows["todo_placeholder"]["baseline_per_1000_lines"])
        self.assertGreater(
            rows["todo_placeholder"]["subject_per_1000_lines"], 0)

    def test_cli_path_snapshot_and_symlink(self):
        from lacuna.cli import main
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "root"; root.mkdir()
            outside = Path(td) / "outside.py"
            outside.write_text("password = 'outsidesecret99'\n")
            (root / "main.py").write_text(
                "Certainly! Here is the implementation\n"
                "# Why: chosen because simple\nx = 1\n")
            try:
                (root / "link.py").symlink_to(outside)
            except OSError:
                pass
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main(["ai-breadcrumbs", "--path", str(root),
                           "--json"])
            self.assertEqual(rc, 0)
            report = json.loads(buf.getvalue())
            self.assertIsNone(report["verdict"])
            self.assertNotIn("outsidesecret99", buf.getvalue())
            self.assertIn("recommendations", report)
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main(["ai-breadcrumbs", "--path", str(root)])
            self.assertEqual(rc, 0)
            self.assertIn("personality != identity", buf.getvalue())
            self.assertIn("Recommendations", buf.getvalue())
            snap = Path(td) / "snap.json"
            snap.write_text(json.dumps(
                [{"name": "a/b", "description": "TODO foo example.com"},
                 {"name": "c/d", "description": "secret",
                  "private": True}]))
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main(["ai-breadcrumbs", "--snapshot", str(snap),
                           "--json"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(buf.getvalue())
                             ["artifacts_scanned"], 1)


if __name__ == "__main__":
    unittest.main()
