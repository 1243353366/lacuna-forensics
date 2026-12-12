// Breadcrumb forensics, browser parity with src/lacuna/breadcrumbs.py.
// Redaction mandatory: suspected secret values never emitted, hash prefix only.
export const COMPETING = [
  "ordinary: joke, test fixture, example, or placeholder text",
  "accidental leak: artifact left without intent to disclose",
  "ego signature: deliberate marker claiming credit",
  "genuine breadcrumb: pointer left for a later reader",
  "false flag: planted to misdirect attribution",
  "deliberate rat-out: pointer intended to expose associates",
];
export const PATTERNS = [
  ["secret_assignment", /\b(?:[\w-]*?(?:password|passwd|api[_-]?key|secret|token|private[_-]?key)[\w-]*)\s*[:=]\s*['"]([^'"]{3,})['"]/gi, 1, "secret-like assignment (value redacted)"],
  ["secret_assignment_unquoted", /\b(?:[\w-]*?(?:password|passwd|api[_-]?key|secret|token|private[_-]?key)[\w-]*)\s*[:=]\s*([A-Za-z0-9][A-Za-z0-9._~+/=-]{2,})/gi, 1, "unquoted secret-like assignment (value redacted)"],
  ["bearer_token", /\b(?:Authorization\b\s*[:=]?\s*)?Bearer\s+([A-Za-z0-9][A-Za-z0-9._~+/=-]{7,})/gi, 1, "bearer token (value redacted)"],
  ["aws_access_key_id", /\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b/g, 1, "AWS access key id (value redacted)"],
  ["jwt_token", /\b(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b/g, 1, "JWT-shaped token (value redacted)"],
  ["todo_secret", /\b(TODO|FIXME|XXX|HACK)\b[^\n]{0,80}?\b(password|secret|token|credential|key)\b/gi, 0, "TODO/FIXME near secret vocabulary"],
  ["build_path_username", /(?:[A-Z]:\\Users\\|\/home\/|\/Users\/)([A-Za-z0-9._-]{2,})[/\\]/gi, 1, "build/home path containing a username (redacted)"],
  ["internal_hostname", /\b([a-z0-9][a-z0-9-]*\.(?:internal|local|corp|lan|intranet))\b/gi, 1, "internal-looking hostname (redacted)"],
  ["user_agent_string", /\bUSER[_-]?AGENT\b\s*[:=]\s*['"]([^'"]+)['"]/gi, 1, "hard-coded user-agent string (value redacted)"],
  ["borrowed_from", /\b(borrowed|copied|adapted|taken|forked)\s+from\s+([A-Za-z0-9_@./-]{2,40})/gi, 2, "borrowed-from reference (redacted)"],
  ["person_reference", /\b([A-Z][a-z]{2,})'s\s+(version|script|code|implementation|deployment)\b/g, 1, "named-person comparison reference (name redacted)"],
  ["debug_backdoor_pattern", /(username\s*==\s*['"]admin['"]|unlock[_ ]?everything|disable[_ ]?(logging|security|monitoring)|bypass[_ ]?(auth|security|login)|backdoor)/gi, 0, "debug/admin bypass pattern"],
  ["disabled_feature", /(if\s*\(\s*false\s*\)|if\s+0\s*:|FEATURE_[A-Z_]+\s*=\s*false|executeSuperSecret\w*)/gi, 0, "disabled feature / dead-code switch"],
  ["angry_comment", /(DO NOT TOUCH|why is this still here|i'?m sorry|TEMPORARY FIX|seriously temporary|do not remove)/gi, 0, "frustration/legacy comment marker"],
  ["timestamp_comment", /\b(20\d\d[-/]\d{1,2}[-/]\d{1,2}|\d{1,2}\/\d{1,2}\/20\d\d)\b[^\n]{0,40}?\b(\d{1,2}:\d{2}\s*(?:AM|PM)?)\b/g, 0, "dated/timestamped comment-like text"],
  ["fake_variable_name", /\b(definitely_not_\w+|not_a_password|secret_nuclear\w*|totally_not_\w+)\b/gi, 0, "joke/fake secret variable name"],
  ["author_marker", /\bAUTHOR\b\s*[:=]?\s*['"]([^'"]+)['"]/gi, 1, "author/handle marker (value redacted)"],
  ["fbmd_metadata", /\b(FBMD[0-9A-Fa-f]{8,})\b/g, 1, "FBMD-shaped IPTC metadata identifier in text (value redacted); purpose unknown"],
  ["todo_fixme", /\b(TODO|FIXME)\b/g, 0, "TODO/FIXME marker"],
];
async function hashPrefix(v) {
  if (globalThis.crypto?.subtle) {
    const b = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(String(v)));
    return [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, "0")).join("").slice(0, 12);
  }
  let h = 0; for (const c of String(v)) h = (h * 31 + c.codePointAt(0)) >>> 0;
  return "fnv" + h.toString(16).padStart(8, "0"); // fallback, labelled by prefix
}
function secretValues(text) {
  const vals = new Set();
  for (const [, rx, group] of PATTERNS) {
    if (!group) continue;
    rx.lastIndex = 0;
    for (const m of text.matchAll(rx)) if (m[group] && m[group].length >= 3) vals.add(m[group]);
  }
  return vals;
}
function redactMetadata(value, limit, secrets) {
  let out = String(value ?? "").slice(0, limit);
  for (const v of [...secrets].sort((a, b) => b.length - a.length))
    if (out.includes(v)) out = out.split(v).join("[redacted]");
  for (const [type, rx, group] of PATTERNS) {
    if (!group) continue;
    rx.lastIndex = 0;
    out = out.replace(rx, `[redacted:${type}]`);
  }
  // Bare credential-shaped tokens (mixed letters+digits, >=8) in
  // metadata match no assignment pattern; scrub them too, matching
  // Python _scrub_credential_tokens. Over-redacts some ordinary
  // names; accepted cost of metadata never becoming the leak.
  out = out.replace(/[A-Za-z0-9][A-Za-z0-9_-]{7,}/g, tok =>
    /[0-9]/.test(tok) && /[A-Za-z]/.test(tok) ? "[redacted]" : tok);
  return out.slice(0, limit);
}
export async function analyzeBreadcrumbs(artifacts) {
  const findings = [], emojiRepos = new Map(), markerRepos = new Map(), errors = [];
  let scanned = 0;
  for (const art of (artifacts || []).slice(0, 5000)) {
    if (!art || typeof art !== "object") { errors.push("non-object artifact skipped"); continue; }
    if (typeof art.text !== "string") continue;
    const text = art.text.slice(0, 200000);
    const secrets = secretValues(text);
    const repo = redactMetadata(art.repo || "unknown", 200, secrets);
    const kind = redactMetadata(art.kind || "text", 50, secrets);
    const location = redactMetadata(art.location || "", 300, secrets);
    scanned++;
    for (const e of new Set(text.match(/[\u{1F300}-\u{1FAFF}\u2600-\u27BF]/gu) || [])) {
      if (!emojiRepos.has(e)) emojiRepos.set(e, new Set());
      emojiRepos.get(e).add(repo);
    }
    const lines = text.split("\n");
    for (let i = 0; i < lines.length; i++) {
      for (const [type, rx, group, desc] of PATTERNS) {
        rx.lastIndex = 0;
        for (const m of lines[i].matchAll(rx)) {
          if (findings.length >= 2000) break;
          const value = group ? m[group] : m[0];
          const h = await hashPrefix(value);
          findings.push({
            id: "B" + String(findings.length + 1).padStart(3, "0"), type,
            label: "directly_present", interpretation_label: "plausible_explanation",
            confidence_tier: "established",
            statement: `${desc} present in ${repo} (${kind}) at ${location}:${i + 1}; meaning not established.`,
            repo, kind, location, line: i + 1,
            value_sha256_prefix: h,
            value_redacted: true, competing_explanations: [...COMPETING],
            would_falsify: ["context showing fixture/example/joke use",
              "history showing deliberate planting by another author (multi-author check)"],
          });
          if (type === "author_marker" || type === "user_agent_string") {
            const key = type + "\0" + h;
            if (!markerRepos.has(key)) markerRepos.set(key, new Set());
            markerRepos.get(key).add(repo);
          }
        }
      }
    }
  }
  const repeated = [];
  for (const [e, repos] of [...emojiRepos].sort((a, b) => a[0] < b[0] ? -1 : 1)) if (repos.size >= 2)
    repeated.push({ marker_kind: "emoji", marker_sha256_prefix: await hashPrefix(e),
      repos: [...repos].sort().slice(0, 50), repo_count: repos.size });
  for (const [key, repos] of [...markerRepos].sort((a, b) => a[0] < b[0] ? -1 : 1)) if (repos.size >= 2)
    repeated.push({ marker_kind: key.split("\0")[0], marker_sha256_prefix: key.split("\0")[1],
      repos: [...repos].sort().slice(0, 50), repo_count: repos.size });
  const counts = {};
  for (const f of findings) counts[f.type] = (counts[f.type] || 0) + 1;
  const sortedCounts = {};
  for (const k of Object.keys(counts).sort()) sortedCounts[k] = counts[k];
  return { guardrail: "No verdict. A breadcrumb pattern describes an artifact, not a person: no attribution verdict, no intent claim. Suspected secret values are redacted (hash prefix only). Presence is directly_present; meaning is at most plausible_explanation.",
    verdict: null, artifacts_scanned: scanned, errors: errors.slice(0, 50),
    truncated: findings.length >= 2000, counts_by_type: sortedCounts,
    findings, repeated_markers: repeated,
    self_attack: { note: "Pattern presence is established; every meaning claim stays plausible at best. Shared templates, fixtures, and multi-author history are ordinary causes that stay live. Redaction prevents this report itself becoming a leak." } };
}
export function parseGitHubInput(raw) {
  const s = String(raw || "").trim();
  const ownerOk = o => /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$/.test(o);
  const repoOk = r => /^[A-Za-z0-9_.-]+$/.test(r) && !/^\.{1,2}$/.test(r) &&
    !r.split("/").some(seg => seg === "." || seg === "..");
  let m = s.match(/^(?:https?:\/\/)?(?:www\.)?github\.com[/:]([A-Za-z0-9-]+)(?:\/([A-Za-z0-9_.-]+?))?(?:\.git)?(?:\/(?:tree|blob|commits|issues|pulls?)(?:\/[^?#]*)?)?\/?(?:[?#].*)?$/i)
       || s.match(/^git@github\.com:([A-Za-z0-9-]+)\/([A-Za-z0-9_.-]+?)(?:\.git)?\/?(?:[?#].*)?$/i);
  if (m) {
    if (!ownerOk(m[1])) return null;
    if (m[2]) return repoOk(m[2]) ? { type: "repo", owner: m[1], repo: m[2] } : null;
    return { type: "user", owner: m[1] };
  }
  m = s.match(/^([A-Za-z0-9-]+)\/([A-Za-z0-9_.-]+?)(?:\.git)?\/?(?:[?#].*)?$/);
  if (m) return ownerOk(m[1]) && repoOk(m[2]) ? { type: "repo", owner: m[1], repo: m[2] } : null;
  if (ownerOk(s)) return { type: "user", owner: s };
  return null;
}
