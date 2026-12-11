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
if __name__ == "__main__":
    unittest.main()
