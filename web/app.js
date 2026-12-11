import { analyzeBreadcrumbs, parseGitHubInput } from "./breadcrumbs.js";
const $ = id => document.getElementById(id);
let lastReport = null;
const MAX_JSON_BYTES = 2_000_000;
const MAX_README_B64 = 200_000;
async function api(path, state) {
  if (state.rateStopped) return null; // rate stop: no further calls
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), 15000);
  let r;
  try {
    r = await fetch("https://api.github.com" + path, {
      headers: { Accept: "application/vnd.github+json" }, signal: ctl.signal });
  } catch (e) {
    state.partial = true;
    if (e && e.name === "AbortError") return null;
    throw e;
  } finally { clearTimeout(timer); }
  const remaining = r.headers.get("x-ratelimit-remaining");
  if (remaining !== null && Number(remaining) <= 1) {
    state.partial = true; state.rateStopped = true;
  }
  if (r.status === 403 || r.status === 429) {
    state.partial = true; state.rateStopped = true; return null;
  }
  if (!r.ok) throw new Error("GitHub API " + r.status + " for " + path);
  const body = await r.text();
  if (body.length > MAX_JSON_BYTES) { state.partial = true; state.truncated = true; return null; }
  try { return JSON.parse(body); } catch { state.partial = true; return null; }
}
function isPrivate(r) {
  return Boolean(r && (r.private ||
    (typeof r.visibility === "string" &&
     r.visibility.trim().toLowerCase() === "private")));
}
async function collect(target, state) {
  const arts = [];
  let repos = [];
  if (target.type === "user") {
    // User mode is shallow by design: descriptions only, no commits/README.
    repos = await api(`/users/${encodeURIComponent(target.owner)}/repos?per_page=100&type=owner`, state) || [];
    if (repos.length >= 100) state.truncated = true;
  } else {
    const r = await api(`/repos/${encodeURIComponent(target.owner)}/${encodeURIComponent(target.repo)}`, state);
    if (r) repos = [r];
  }
  for (const r of repos.slice(0, 100)) {
    if (isPrivate(r)) { state.private_excluded++; continue; }
    const name = r.full_name || r.name;
    if (r.description) arts.push({ repo: name, kind: "description", location: "description", text: String(r.description).slice(0, 2000) });
    if (target.type === "repo") {
      const commits = await api(`/repos/${encodeURIComponent(target.owner)}/${encodeURIComponent(target.repo)}/commits?per_page=30`, state) || [];
      for (const c of commits) if (c.commit?.message)
        arts.push({ repo: name, kind: "commit_message", location: (c.sha || "").slice(0, 12), text: String(c.commit.message).slice(0, 2000) });
      try {
        const readme = await api(`/repos/${encodeURIComponent(target.owner)}/${encodeURIComponent(target.repo)}/readme`, state);
        if (readme?.content) {
          const b64 = String(readme.content).replace(/\n/g, "");
          if (b64.length > MAX_README_B64) { state.partial = true; state.truncated = true; }
          const bin = atob(b64.slice(0, MAX_README_B64));
          const bytes = Uint8Array.from(bin, ch => ch.charCodeAt(0));
          const text = new TextDecoder("utf-8").decode(bytes).slice(0, 100000);
          arts.push({ repo: name, kind: "readme", location: readme.path || "README", text });
        }
      } catch { state.partial = true; }
    }
  }
  return arts;
}
$("form").addEventListener("submit", async ev => {
  ev.preventDefault();
  const target = parseGitHubInput($("target").value);
  if (!target) { $("status").textContent = "Enter a username, owner/repo, or github.com URL."; return; }
  $("status").textContent = "Collecting public artifacts…" +
    (target.type === "user" ? " (user mode is shallow: repo descriptions only)" : "");
  const state = { partial: false, truncated: false, private_excluded: 0, rateStopped: false };
  try {
    const arts = await collect(target, state);
    const report = await analyzeBreadcrumbs(arts);
    lastReport = { subject: target, ...state, ...report };
    $("export").disabled = false;
    $("status").textContent = `Done. ${report.artifacts_scanned} artifacts, ${report.findings.length} breadcrumb findings` +
      (target.type === "user" ? " (shallow user mode: descriptions only; use owner/repo for commits + README)" : "") +
      (state.partial ? " (partial: rate limit, timeout, or missing data)" : "") +
      (state.truncated ? " (truncated: bounds reached)" : "") + ". Verdict: null.";
    const pre = document.createElement("pre");
    pre.textContent = JSON.stringify(lastReport, null, 2);
    $("results").replaceChildren(pre);
  } catch (e) {
    $("status").textContent = "Failed: " + e.message + " (partial data not analyzed)";
  }
});
$("export").addEventListener("click", () => {
  if (!lastReport) return;
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([JSON.stringify(lastReport, null, 2)], { type: "application/json" }));
  a.download = "lacuna-breadcrumb-report.json"; a.click();
  URL.revokeObjectURL(a.href);
});
