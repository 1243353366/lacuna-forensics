import io, json, sys, tempfile, unittest
from contextlib import redirect_stdout
from pathlib import Path as _P
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))
from lacuna.breadcrumbs import analyze_breadcrumbs, artifacts_from_snapshot

SAMPLE = """// TODO: remove, password: "hunter2secret"
#define AUTHOR "ShadowWolf69"
const char* p = "C:\\Users\\Mike\\Desktop\\Malware\\Final\\";
server = "backup.northstar.internal"
USER_AGENT = "Phoenix-Node-4"
# borrowed from greg's deployment script
if username == "admin": unlock_everything()
if (false) { executeSuperSecretMode(); }
// DO NOT TOUCH why is this still here
/* visited 4/17/2022 11:36 PM */
char definitely_not_password[64];
# Works better than Alex's version
"""
class T(unittest.TestCase):
    def setUp(self):
        self.r = analyze_breadcrumbs([
            {"repo": "a/x", "kind": "code", "location": "main.c", "text": SAMPLE + "\n🐸"},
            {"repo": "a/y", "kind": "readme", "location": "README", "text": "hi 🐸 TODO fix"}])
    def test_types(self):
        t = self.r["counts_by_type"]
        for k in ["secret_assignment","build_path_username","internal_hostname",
                  "user_agent_string","borrowed_from","debug_backdoor_pattern",
                  "disabled_feature","angry_comment","timestamp_comment",
                  "fake_variable_name","author_marker","todo_fixme"]:
            self.assertIn(k, t, k)
    def test_redaction(self):
        blob = json.dumps(self.r)
        for secret in ["hunter2secret", "ShadowWolf69", "Mike", "northstar",
                       "Phoenix-Node-4", "greg", "Alex"]:
            self.assertNotIn(secret, blob)
        self.assertIsNone(self.r["verdict"])
        for f in self.r["findings"]:
            self.assertTrue(f["value_redacted"])
            self.assertEqual(f["label"], "directly_present")
            self.assertIn("ordinary", f["competing_explanations"][0])
    def test_repeated_emoji(self):
        self.assertTrue(any(m["marker_kind"]=="emoji" and m["repo_count"]==2
                            for m in self.r["repeated_markers"]))
    def test_junk(self):
        r = analyze_breadcrumbs([None, {"text": 5}, {"repo": "x", "text": ""}])
        self.assertEqual(r["findings"], [])
        json.dumps(r, allow_nan=False)
    def test_snapshot_private_excluded(self):
        arts = artifacts_from_snapshot([
            {"name": "a", "description": "TODO x", "private": True},
            {"name": "b", "description": "hello", "top_level": ["README.md"]}])
        self.assertEqual([a["repo"] for a in arts], ["b", "b"])
    def test_metadata_secret_redacted(self):
        secret = "hunter2secret"
        r = analyze_breadcrumbs([{
            "repo": f'a/{secret}', "kind": f'password="{secret}"',
            "location": f'/home/{secret}/x password={secret}',
            "text": f'password: "{secret}"\nAuthorization: Bearer abcdefgh12345678\ntoken=unquotedsecret99'}])
        blob = json.dumps(r)
        for v in [secret, "abcdefgh12345678", "unquotedsecret99"]:
            self.assertNotIn(v, blob)
        self.assertIn("bearer_token", r["counts_by_type"])
        self.assertIn("secret_assignment_unquoted", r["counts_by_type"])
    def test_secret_only_in_metadata_and_aws_jwt(self):
        secret = "hunter2secret"
        jwt = ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
               "eyJzdWIiOiIxMjM0NTY3ODkwIn0."
               "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U")
        r = analyze_breadcrumbs([
            {"repo": f"a/{secret}", "kind": "text",
             "location": f"{secret}.py", "text": "TODO x"},
            {"repo": "a/y", "kind": "text", "location": ".env",
             "text": "AWS_SECRET_ACCESS_KEY="
                     "wJalrXUtnFEMI/K7MDENG/" "bPxRfiCYEXAMPLEKEY\n"
                     "ASIA" "IOSFODNN7EXAMPLE\n" + jwt}])
        blob = json.dumps(r)
        for v in (secret, "wJalrXUtnFEMI", "ASIA" "IOSFODNN7EXAMPLE", jwt):
            self.assertNotIn(v, blob)
        self.assertIn("aws_access_key_id", r["counts_by_type"])
        self.assertIn("jwt_token", r["counts_by_type"])
        self.assertIn("secret_assignment_unquoted", r["counts_by_type"])
    def test_snapshot_visibility_private(self):
        arts = artifacts_from_snapshot([
            {"name": "a", "description": "TODO", "visibility": "private"},
            {"name": "b", "description": "TODO", "private": 1},
            {"name": "c", "description": "hello", "visibility": "public"}])
        self.assertEqual([a["repo"] for a in arts], ["c"])
    def test_cli_symlink_contained_and_snapshot_cap(self):
        from lacuna.cli import main
        with tempfile.TemporaryDirectory() as td:
            root = _P(td) / "root"; root.mkdir()
            outside = _P(td) / "outside.txt"
            outside.write_text('password: "outsidesecret99"')
            (root / "ok.md").write_text("TODO hello")
            try:
                (root / "link.md").symlink_to(outside)
            except OSError:
                self.skipTest("symlinks unavailable")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main(["breadcrumbs", "--path", str(root), "--json"])
            self.assertEqual(rc, 0)
            self.assertNotIn("outsidesecret99", buf.getvalue())
            self.assertNotIn("secret_assignment", buf.getvalue())
            big = _P(td) / "big.json"
            with open(big, "wb") as fh:
                fh.seek(10 * 1024 * 1024)
                fh.write(b"[]")
            self.assertEqual(main(["breadcrumbs", "--snapshot", str(big)]), 2)
class TriggerGatingEquivalenceTests(unittest.TestCase):
    """The trigger prefilter (performance) must never change findings:
    compare against the ungated per-line x per-pattern reference."""

    FRAGMENTS = [
        'password: "hunter2secret"', "passwd=abc12345", "APIKEY = 'xyz98765'",
        "api-key: 'xyz98765'", "private_key = 'xyz98765'",
        "token=unquotedsecret99", "Authorization: Bearer abcdefgh12345678",
        "TODO rotate the secret", "FIXME credential handling", "XXX hack key",
        "C:\\Users\\Mike\\Desktop\\x", "/home/someuser/project/f.py",
        "/Users/someuser/project/f.py", "host db1.internal", "a.local",
        "b.corp", "c.lan", "d.intranet", 'USER_AGENT = "Phoenix-Node-4"',
        "user-agent: 'SomeAgent/1.0'", "borrowed from greg", "copied from x/y",
        "adapted from z", "taken from w", "forked from v",
        "Alex's version", "Greg's script", 'username == "admin"',
        "unlock_everything()", "disable_logging()", "bypass_auth()",
        "backdoor", "if (false) {}", "if 0:", "FEATURE_X = false",
        "executeSuperSecretMode()", "DO NOT TOUCH", "why is this still here",
        "i'm sorry", "im sorry", "TEMPORARY FIX", "seriously temporary",
        "do not remove", "2022-04-17 11:36", "4/17/2022 11:36 PM",
        "definitely_not_password", "not_a_password", "secret_nuclear_codes",
        "totally_not_a_thing", 'AUTHOR = "ShadowWolf69"', "TODO fix",
        "FIXME later", "todo lowercase only", "ordinary prose, no markers",
        "capital apiary privateer authorial taken-for-granted",
        "", "   ", "12345 2022 no time here",
        "paſſword: 'hunter2xyz'",  # Unicode IGNORECASE: ſ matches s
    ]

    def _reference_counts(self, texts):
        from lacuna.breadcrumbs import PATTERNS
        counts = {}
        for text in texts:
            for line in text.splitlines():
                for typ, rx, _g, _d in PATTERNS:
                    n = len(rx.findall(line))
                    if n:
                        counts[typ] = counts.get(typ, 0) + n
        return counts

    def test_gated_matches_ungated_reference(self):
        # One artifact per fragment, plus all fragments combined.
        texts = self.FRAGMENTS + ["\n".join(self.FRAGMENTS)]
        arts = [{"repo": f"r{i}", "kind": "text", "location": "f",
                 "text": t} for i, t in enumerate(texts)]
        r = analyze_breadcrumbs(arts)
        self.assertEqual(r["counts_by_type"], self._reference_counts(texts))
        self.assertFalse(r["truncated"])

    def test_cap_freezes_findings_but_counts_scanned_and_emoji(self):
        dense = "TODO x\n" * 3000  # > MAX_FINDINGS findings in artifact 1
        r = analyze_breadcrumbs([
            {"repo": "a/one", "kind": "text", "location": "f", "text": dense + "🐸"},
            {"repo": "a/two", "kind": "text", "location": "f",
             "text": "TODO later 🐸"}])
        self.assertEqual(len(r["findings"]), 2000)
        self.assertTrue(r["truncated"])
        self.assertEqual(r["artifacts_scanned"], 2)
        self.assertTrue(any(m["marker_kind"] == "emoji"
                            and m["repo_count"] == 2
                            for m in r["repeated_markers"]))
        self.assertTrue(all(f["repo"] == "a/one" for f in r["findings"]))

    def test_benign_large_text_no_findings(self):
        text = "ordinary prose with no markers at all here\n" * 4500
        r = analyze_breadcrumbs(
            [{"repo": f"r{i}", "kind": "readme", "location": "README",
              "text": text} for i in range(20)])
        self.assertEqual(r["findings"], [])
        self.assertEqual(r["artifacts_scanned"], 20)


if __name__ == "__main__":
    unittest.main()
