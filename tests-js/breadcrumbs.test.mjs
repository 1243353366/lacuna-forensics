import test from "node:test";
import assert from "node:assert";
import { analyzeBreadcrumbs, parseGitHubInput } from "../web/breadcrumbs.js";
test("redacts secrets, labels findings", async () => {
  const r = await analyzeBreadcrumbs([{ repo: "a/x", kind: "code", location: "m.c",
    text: 'password: "hunter2secret"\nserver="backup.northstar.internal"\n// DO NOT TOUCH 🐸' },
    { repo: "a/y", kind: "readme", location: "R", text: "🐸" }]);
  const blob = JSON.stringify(r);
  assert.ok(!blob.includes("hunter2secret") && !blob.includes("northstar"));
  assert.equal(r.verdict, null);
  assert.ok(r.counts_by_type.secret_assignment >= 1);
  assert.ok(r.repeated_markers.some(m => m.repo_count === 2));
});
test("parse inputs", () => {
  assert.deepEqual(parseGitHubInput("1243353366"), { type: "user", owner: "1243353366" });
  assert.deepEqual(parseGitHubInput("https://github.com/a/b"), { type: "repo", owner: "a", repo: "b" });
  assert.equal(parseGitHubInput("https://evil.com/a/b"), null);
  assert.equal(parseGitHubInput(""), null);
});

test("metadata secret redacted, parity fields, repeated markers", async () => {
  const secret = "hunter2secret";
  const mk = repo => ({ repo, kind: `password="${secret}"`,
    location: `/home/${secret}/x`,
    text: `password: "${secret}"\nAUTHOR = "ShadowWolf69"\nUSER_AGENT = "Phoenix-Node-4"\nAuthorization: Bearer abcdefgh12345678\ntoken=unquotedsecret99` });
  const r = await analyzeBreadcrumbs([mk(`a/${secret}`), mk("a/y"), null]);
  const blob = JSON.stringify(r); // export is this JSON
  for (const v of [secret, "ShadowWolf69", "Phoenix-Node-4", "abcdefgh12345678", "unquotedsecret99"])
    assert.ok(!blob.includes(v), v);
  assert.ok(Array.isArray(r.errors) && r.errors.length === 1);
  assert.equal(r.truncated, false);
  assert.ok(r.self_attack && r.self_attack.note.includes("plausible"));
  assert.ok(r.repeated_markers.some(m => m.marker_kind === "author_marker" && m.repo_count === 2));
  assert.ok(r.repeated_markers.some(m => m.marker_kind === "user_agent_string" && m.repo_count === 2));
  assert.ok(r.counts_by_type.bearer_token >= 1);
  assert.ok(r.counts_by_type.secret_assignment_unquoted >= 1);
});
test("parser anchored, dot segments, tree/query", () => {
  assert.equal(parseGitHubInput("https://evil.com/github.com/a/b"), null);
  assert.equal(parseGitHubInput("https://github.com.evil.com/a/b"), null);
  assert.equal(parseGitHubInput("https://notgithub.com/a/b"), null);
  assert.equal(parseGitHubInput("https://github.com/a/.."), null);
  assert.equal(parseGitHubInput("a/.."), null);
  assert.equal(parseGitHubInput("../b"), null);
  assert.deepEqual(parseGitHubInput("https://github.com/a/b/tree/main/src?x=1#y"),
    { type: "repo", owner: "a", repo: "b" });
  assert.deepEqual(parseGitHubInput("https://github.com/a/b?tab=readme"),
    { type: "repo", owner: "a", repo: "b" });
  assert.deepEqual(parseGitHubInput("git@github.com:a/b.git"),
    { type: "repo", owner: "a", repo: "b" });
});
