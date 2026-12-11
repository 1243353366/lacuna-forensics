"""GitHub archaeology: any public author, any public repo.

Generalizes the weird-layer analysis of one account into a product
surface, safely:

- Public data only, via the GitHub REST API on a fixed host
  (``api.github.com``) over HTTPS only; redirects must stay on that
  host/scheme and never carry the Authorization header. No HTML
  scraping, no private-repo access attempts: records marked private
  (truthy ``private`` or ``visibility == "private"``) are excluded
  and counted, never fetched further. An optional token is read from the
  ``LACUNA_GITHUB_TOKEN`` environment variable only, sent as a header,
  and never stored, logged, cached, or echoed.
- Rate limits are respected from response headers; 403/429 stops
  collection and returns a clean partial snapshot, labelled partial.
  Responses are cached locally with timestamps (public bodies only).
  Pagination and repo count are bounded; truncation is labelled.
- Offline mode analyzes a previously collected JSON snapshot with
  zero network. Analysis is a pure function of the snapshot.
- Every claim is epistemology-labelled with competing explanations
  (ordinary first). ``verdict`` is always ``None``. No diagnosis, no
  trait labelling, no credibility score, no single-writer attribution
  when authorship is multi-author. Carey et al. (2015) guardrail:
  pronoun patterns in metadata describe genre, not a person
  (I-talk/narcissism r = .01 in the lab source registry).
- Self-learning is counts only: a local JSON store the user controls,
  holding per-subject pattern presence and rate observations, never
  text, never names, never uploaded. One subject contributes at most
  one observation per pattern per run (poison/drift cap). Synthetic
  calibration counts are kept separate from field counts. Learning
  never changes an epistemic label into a verdict.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from .engine import LABELS, parse_ts

API_HOST = "api.github.com"
API_BASE = f"https://{API_HOST}"
TOKEN_ENV = "LACUNA_GITHUB_TOKEN"
USER_AGENT = "lacuna-forensics (public-data archaeology; +https://github.com/1243353366/lacuna-forensics)"
MAX_REPOS_DEFAULT = 100
MAX_REPOS_HARD = 1000
ENRICH_MAX_DEFAULT = 20
DESCRIPTION_CAP = 2000
AUTHORS_PER_REPO_CAP = 50
TOPICS_CAP = 20
BULK_WINDOW_SECONDS = 3600
BULK_MIN_REPOS = 5
BASELINE_PROVISIONAL_N = 10
BASELINE_FIELD_N = 30
CONFIRMED_LABEL_CAP_PER_RUN = 10
SNAPSHOT_MAX_BYTES = 10 * 1024 * 1024
LEARNING_COUNT_CAP = 1_000_000
_RATE_KEYS = (
    "no_description_rate", "no_license_rate", "no_readme_rate",
    "hyphenated_rate", "boundary_clause_rate",
)

_USERNAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$")
_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")
_BOT_RE = re.compile(r"(\[bot\]$|\bbot\b)", re.IGNORECASE)
_WORD_RE = re.compile(r"[a-z][a-z'-]*")
_BOUNDARY_RE = re.compile(
    r"\b(never|not|no|only|without|defensive only|does not|do not|"
    r"isn't|aren't|non-|read-only)\b", re.IGNORECASE)
_HEDGE_RE = re.compile(
    r"\b(may|might|experimental|unvalidated|prototype|research|"
    r"exploratory|preliminary|attempt|attempts)\b", re.IGNORECASE)
_FIRST_PERSON_RE = re.compile(r"\b(i|my|me|we|our|us)\b", re.IGNORECASE)
_EVIDENCE_LEXICON = (
    "evidence", "provenance", "forensic", "forensics", "audit",
    "research", "analysis", "detection", "detect", "correlation",
    "correlate", "preserve", "explain", "adversarial", "defensive",
    "security", "osint", "intelligence", "triage", "privacy",
    "honest", "canary", "consent", "legal", "agent",
)
_AGENCY_VERBS = (
    "detect", "detects", "correlate", "correlates", "preserve",
    "preserves", "audit", "audits", "explain", "explains",
    "monitor", "monitors", "track", "tracks", "decide", "decides",
)
_BOUNDARY_VOCABULARY = ("guardrail", "guardrails", "calibration",
                        "encoding")
_DETECTORS = (
    "bulk_window", "alphabetical_script", "imported_history",
    "multi_author", "metadata_absence", "boundary_syntax",
    "evidence_lexicon", "validation_stratification",
    "naming_genealogy",
)

GUARDRAIL = (
    "No verdict. Public metadata patterns describe artifacts and "
    "genre, not a person: no diagnosis, no trait labelling, no "
    "credibility score. Carey et al. (2015) guardrail: pronoun "
    "patterns license no trait inference (r = .01). Absence of "
    "metadata is not evidence of intent."
)


class GitHubError(ValueError):
    """Clean, user-facing collection error (never a traceback)."""


# --------------------------------------------------------------------------
# Normalization (shared by API + offline snapshot paths)
# --------------------------------------------------------------------------

def _cap_text(value, cap=DESCRIPTION_CAP):
    if not isinstance(value, str):
        return None, False
    if len(value) > cap:
        return value[:cap], True
    return value, False


def _iso(value):
    """Epoch seconds for an ISO/epoch value, or None."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value) if math.isfinite(value) else None
    if isinstance(value, str):
        return parse_ts(value)
    return None


def _bool_or_none(value):
    return value if isinstance(value, bool) else None


def _int_or_none(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and math.isfinite(value) and value.is_integer():
        return int(value)
    return None


def normalize_repo(raw):
    """Bounded, strict-JSON-safe repo record, or None if unusable/private.

    Returns (record, excluded_reason). Private records are excluded:
    this tool analyzes public data only, even in offline snapshots.
    Unknown fields stay None — unknown is not absent.
    """
    if not isinstance(raw, dict):
        return None, "not_an_object"
    visibility = raw.get("visibility")
    if raw.get("private") or (isinstance(visibility, str)
                              and visibility.strip().lower() == "private"):
        return None, "private_excluded"
    name, _ = _cap_text(raw.get("name"), 200)
    full_name, _ = _cap_text(raw.get("full_name"), 300)
    if not name and full_name and "/" in full_name:
        name = full_name.rsplit("/", 1)[-1]
    if not name:
        return None, "missing_name"
    owner = None
    if isinstance(raw.get("owner"), dict):
        owner, _ = _cap_text(raw["owner"].get("login"), 100)
    if not owner and full_name and "/" in full_name:
        owner = full_name.split("/", 1)[0]
    description, desc_truncated = _cap_text(raw.get("description"))
    if description is not None and not description.strip():
        description = None
    license_spdx = None
    license_known = False
    lic = raw.get("license")
    if isinstance(lic, dict):
        license_known = True
        spdx, _ = _cap_text(lic.get("spdx_id"), 50)
        license_spdx = spdx if spdx and spdx != "NOASSERTION" else None
    elif isinstance(lic, str) and lic:
        license_known = True
        license_spdx = lic[:50]
    elif "license" in raw and lic is None:
        license_known = True  # API explicitly reported no license
    authors = []
    if isinstance(raw.get("authors"), list):
        seen = set()
        for a in raw["authors"]:
            text, _ = _cap_text(a, 100)
            if text and text not in seen:
                seen.add(text)
                authors.append(text)
            if len(authors) >= AUTHORS_PER_REPO_CAP:
                break
    topics = []
    if isinstance(raw.get("topics"), list):
        for t in raw["topics"]:
            text, _ = _cap_text(t, 50)
            if text:
                topics.append(text)
            if len(topics) >= TOPICS_CAP:
                break
    language, _ = _cap_text(raw.get("language"), 50)
    record = {
        "name": name,
        "full_name": full_name or (f"{owner}/{name}" if owner else name),
        "owner": owner,
        "description": description,
        "description_truncated": desc_truncated,
        "language": language,
        "created_at": _iso(raw.get("created_at")),
        "updated_at": _iso(raw.get("updated_at")),
        "pushed_at": _iso(raw.get("pushed_at")),
        "first_commit_at": _iso(raw.get("first_commit_date",
                                        raw.get("first_commit_at"))),
        "last_commit_at": _iso(raw.get("last_commit_date",
                                       raw.get("last_commit_at"))),
        "authors": authors,
        "authors_sampled": bool(raw.get("authors_sampled")),
        "has_readme": _bool_or_none(raw.get("has_readme")),
        "has_tests": _bool_or_none(raw.get("has_tests")),
        "has_ci": _bool_or_none(raw.get("has_ci")),
        "license_spdx": license_spdx,
        "license_known": license_known,
        "topics": topics,
        "fork": _bool_or_none(raw.get("fork")),
        "archived": _bool_or_none(raw.get("archived")),
        "stars": _int_or_none(raw.get("stargazers_count", raw.get("stars"))),
        "forks": _int_or_none(raw.get("forks_count", raw.get("forks"))),
        "commit_count": _int_or_none(raw.get("commit_count_default",
                                             raw.get("commit_count"))),
    }
    return record, None


def normalize_snapshot(raw, subject=None, source="snapshot"):
    """Accept our snapshot schema, {repos:[...]}, or a bare repo list."""
    errors = []
    repos_raw = None
    partial = False
    truncated = False
    collected_at = None
    if isinstance(raw, dict):
        if isinstance(raw.get("repos"), list):
            repos_raw = raw["repos"]
            subject = subject or raw.get("subject")
            partial = bool(raw.get("partial"))
            truncated = bool(raw.get("truncated"))
            collected_at = _iso(raw.get("collected_at"))
            source = raw.get("source") or source
        else:
            errors.append("snapshot object has no 'repos' list")
    elif isinstance(raw, list):
        repos_raw = raw
    else:
        errors.append("snapshot must be an object with 'repos' or a repo list")
    repos = []
    excluded = Counter()
    if repos_raw is not None and len(repos_raw) > MAX_REPOS_HARD:
        # Offline snapshots get the same hard bound as API collection;
        # the excess is labelled, never silently analyzed or dropped.
        excluded["snapshot_cap_exceeded"] = len(repos_raw) - MAX_REPOS_HARD
        repos_raw = repos_raw[:MAX_REPOS_HARD]
        truncated = True
    for item in repos_raw or []:
        record, reason = normalize_repo(item)
        if record is None:
            excluded[reason or "unusable"] += 1
        else:
            repos.append(record)
    return {
        "subject": subject if isinstance(subject, dict) else
                   {"type": "snapshot", "name": None},
        "source": source if isinstance(source, str) else "snapshot",
        "collected_at": collected_at,
        "partial": partial,
        "truncated": truncated,
        "repos": repos,
        "excluded": dict(excluded),
        "errors": errors,
    }


# --------------------------------------------------------------------------
# API client (fixed host, cache, rate-limit partials)
# --------------------------------------------------------------------------

class _RedirectGuard(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urllib.parse.urlparse(newurl)
        try:
            port = parsed.port
        except ValueError:
            port = -1
        # Scheme is checked, not just host: an https -> http downgrade
        # on the same host would put the request (and any credential
        # header urllib copies across) on the wire in cleartext.
        if parsed.scheme != "https" or parsed.hostname != API_HOST \
                or parsed.username or parsed.password \
                or port not in (None, 443):
            raise GitHubError(
                f"refusing redirect off https://{API_HOST}")
        new_req = super().redirect_request(
            req, fp, code, msg, headers, newurl)
        if new_req is not None:
            # Strip Authorization on ANY redirect, even same-host:
            # credentials go only to the exact URL we constructed.
            for store in (new_req.headers, new_req.unredirected_hdrs):
                for key in [k for k in store
                            if k.lower() == "authorization"]:
                    del store[key]
        return new_req


def _default_opener(url, headers):
    request = urllib.request.Request(url, headers=headers, method="GET")
    opener = urllib.request.build_opener(_RedirectGuard)
    try:
        with opener.open(request, timeout=30) as resp:
            return resp.status, dict(resp.headers.items()), resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers.items()) if exc.headers else {}, \
            exc.read() if hasattr(exc, "read") else b""


def _header(headers, name):
    for key, value in (headers or {}).items():
        if key.lower() == name:
            return value
    return None


class GitHubClient:
    """Bounded public-API collector. ``opener`` is injectable for tests:
    opener(url, headers) -> (status, headers, body_bytes)."""

    def __init__(self, opener=None, cache_dir=None, cache_ttl=3600,
                 token=None, now=None):
        self._opener = opener or _default_opener
        self.cache_dir = Path(cache_dir) if cache_dir else None
        self.cache_ttl = cache_ttl
        # Token value is held only to build the header; never logged,
        # cached, or included in any report/snapshot.
        self._token = token if token is not None else os.environ.get(TOKEN_ENV)
        self._now = now or time.time
        self.rate_limit = {"remaining": None, "reset": None}
        self.requests_made = 0
        self.cache_hits = 0
        self.stopped_reason = None

    def _cache_path(self, url):
        digest = hashlib.sha256(url.encode("utf-8")).hexdigest()
        return self.cache_dir / f"{digest}.json"

    def _cache_read(self, url):
        if not self.cache_dir or self.cache_ttl <= 0:
            return None
        try:
            data = json.loads(self._cache_path(url).read_text("utf-8"))
        except (OSError, ValueError):
            return None
        if not isinstance(data, dict) or data.get("url") != url:
            return None
        fetched = data.get("fetched_at")
        if isinstance(fetched, bool) or \
                not isinstance(fetched, (int, float)) or \
                not math.isfinite(fetched):
            return None
        age = self._now() - fetched
        # A future timestamp is not fresh: it would otherwise stay
        # "within TTL" until wall-clock catches up, however far out.
        if age < 0 or age > self.cache_ttl:
            return None
        if not isinstance(data.get("status"), int) or \
                not isinstance(data.get("headers"), dict) or \
                not isinstance(data.get("body"), str):
            return None
        return data

    def _cache_write(self, url, status, headers, body_text):
        if not self.cache_dir:
            return
        try:
            self.cache_dir.mkdir(parents=True, exist_ok=True)
            payload = {
                "url": url, "fetched_at": self._now(), "status": status,
                # Only non-sensitive headers are cached. Never auth.
                "headers": {k: v for k, v in headers.items()
                            if k.lower() in ("etag", "link",
                                             "x-ratelimit-remaining",
                                             "x-ratelimit-reset")},
                "body": body_text,
            }
            tmp = self._cache_path(url).with_suffix(".tmp")
            tmp.write_text(json.dumps(payload), "utf-8")
            tmp.replace(self._cache_path(url))
        except OSError:
            pass  # cache is an optimization, never a failure mode

    def get_json(self, path):
        """Return parsed JSON, or None when collection must stop
        (rate limit / forbidden). Raises GitHubError on clean failures
        such as 404 or malformed JSON."""
        if self.stopped_reason:
            return None
        if self.rate_limit["remaining"] == 0:
            self.stopped_reason = "rate_limit_exhausted"
            return None
        url = API_BASE + path
        cached = self._cache_read(url)
        if cached is not None:
            self.cache_hits += 1
            status, headers, body = cached["status"], cached["headers"], \
                cached["body"]
        else:
            headers = {"Accept": "application/vnd.github+json",
                       "User-Agent": USER_AGENT,
                       "X-GitHub-Api-Version": "2022-11-28"}
            if self._token:
                headers["Authorization"] = f"Bearer {self._token}"
            try:
                status, resp_headers, raw = self._opener(url, headers)
            except GitHubError:
                raise
            except Exception as exc:  # network failure: clean partial
                self.stopped_reason = f"network_error:{type(exc).__name__}"
                return None
            self.requests_made += 1
            headers = resp_headers or {}
            body = raw.decode("utf-8", "replace") if isinstance(
                raw, (bytes, bytearray)) else str(raw)
            if status == 200:
                self._cache_write(url, status, headers, body)
        remaining = _header(headers, "x-ratelimit-remaining")
        reset = _header(headers, "x-ratelimit-reset")
        try:
            self.rate_limit["remaining"] = int(remaining) \
                if remaining is not None else self.rate_limit["remaining"]
        except (TypeError, ValueError):
            pass
        try:
            self.rate_limit["reset"] = int(reset) \
                if reset is not None else self.rate_limit["reset"]
        except (TypeError, ValueError):
            pass
        if status in (403, 429):
            self.stopped_reason = f"http_{status}_rate_or_forbidden"
            return None
        if status == 404:
            raise GitHubError(f"not found (public API): {path.split('?')[0]}")
        if status != 200:
            self.stopped_reason = f"http_{status}"
            return None
        try:
            return json.loads(body)
        except (ValueError, RecursionError):
            raise GitHubError(
                f"malformed JSON from API: {path.split('?')[0]}") from None


def _validate_username(username):
    if not isinstance(username, str) or not _USERNAME_RE.match(username):
        raise GitHubError(f"invalid GitHub username: {username!r}")
    return username


def _validate_repo_slug(slug):
    parts = slug.split("/") if isinstance(slug, str) else []
    if len(parts) != 2 or not _USERNAME_RE.match(parts[0]) or \
            not _REPO_RE.match(parts[1]) or parts[1] in (".", ".."):
        raise GitHubError(f"invalid repo slug (want owner/name): {slug!r}")
    return parts[0], parts[1]


def _enrich_repo(client, record):
    """Best-effort public enrichment: recent commits (authors, last
    commit) + root contents (README/test/CI surface). Unknown stays
    None; presence is surface, not verification."""
    owner, name = record["owner"], record["name"]
    if not owner:
        return record
    q = lambda s: urllib.parse.quote(s, safe="")
    commits = client.get_json(
        f"/repos/{q(owner)}/{q(name)}/commits?per_page=100")
    if isinstance(commits, list) and commits:
        authors, seen = [], set()
        dates = []
        for commit in commits[:100]:
            if not isinstance(commit, dict):
                continue
            inner = commit.get("commit") if isinstance(
                commit.get("commit"), dict) else {}
            author = inner.get("author") if isinstance(
                inner.get("author"), dict) else {}
            who = author.get("name")
            login = commit.get("author", {}).get("login") \
                if isinstance(commit.get("author"), dict) else None
            label = login or who
            if isinstance(label, str) and label not in seen:
                seen.add(label)
                authors.append(label[:100])
            ts = _iso(author.get("date"))
            if ts is not None:
                dates.append(ts)
        if authors:
            record["authors"] = authors[:AUTHORS_PER_REPO_CAP]
            record["authors_sampled"] = len(commits) >= 100
        if dates:
            record["last_commit_at"] = max(dates)
            if len(commits) < 100:
                record["first_commit_at"] = min(dates)
                record["commit_count"] = len(commits)
    contents = client.get_json(f"/repos/{q(owner)}/{q(name)}/contents")
    if isinstance(contents, list):
        names = [c.get("name", "") for c in contents
                 if isinstance(c, dict) and isinstance(c.get("name"), str)]
        lowered = [n.lower() for n in names]
        record["has_readme"] = any(n.startswith("readme") for n in lowered)
        record["has_tests"] = any(
            n in ("test", "tests", "spec", "__tests__") or
            n.startswith("test_") for n in lowered)
        # Root listing shows .github presence only; workflows inside it
        # are not listed, so CI stays unknown unless already known.
        if ".github" not in lowered:
            record["has_ci"] = False
    return record


def fetch_github_snapshot(username=None, repo=None, client=None,
                          max_repos=MAX_REPOS_DEFAULT,
                          enrich_max=ENRICH_MAX_DEFAULT):
    """Collect a bounded public snapshot for a user or a single repo."""
    if bool(username) == bool(repo):
        raise GitHubError("supply exactly one of username or repo")
    max_repos = max(1, min(int(max_repos), MAX_REPOS_HARD))
    enrich_max = max(0, min(int(enrich_max), MAX_REPOS_HARD))
    client = client or GitHubClient()
    raw_repos = []
    truncated = False
    if repo:
        owner, name = _validate_repo_slug(repo)
        data = client.get_json(
            f"/repos/{urllib.parse.quote(owner, safe='')}/"
            f"{urllib.parse.quote(name, safe='')}")
        if isinstance(data, dict):
            raw_repos = [data]
        subject = {"type": "repo", "name": f"{owner}/{name}"}
    else:
        _validate_username(username)
        subject = {"type": "user", "name": username}
        page = 1
        while len(raw_repos) < max_repos:
            data = client.get_json(
                f"/users/{urllib.parse.quote(username, safe='')}/repos"
                f"?per_page=100&page={page}&type=owner&sort=created")
            if data is None:
                break
            if not isinstance(data, list):
                raise GitHubError("malformed repo list from API")
            if not data:
                break
            raw_repos.extend(data)
            if len(data) < 100:
                break
            page += 1
            if len(raw_repos) >= max_repos:
                truncated = True
        if len(raw_repos) > max_repos:
            raw_repos = raw_repos[:max_repos]
            truncated = True
    snapshot = normalize_snapshot(
        {"repos": raw_repos, "subject": subject, "source": "github_api",
         "partial": bool(client.stopped_reason), "truncated": truncated,
         "collected_at": client._now()})
    enriched = 0
    for record in snapshot["repos"]:
        if enriched >= enrich_max or client.stopped_reason:
            break
        _enrich_repo(client, record)
        enriched += 1
    snapshot["partial"] = bool(client.stopped_reason)
    snapshot["collection"] = {
        "requests_made": client.requests_made,
        "cache_hits": client.cache_hits,
        "rate_limit_remaining": client.rate_limit["remaining"],
        "rate_limit_reset": client.rate_limit["reset"],
        "stopped_reason": client.stopped_reason,
        "max_repos_cap": max_repos,
        "enriched_repos": enriched,
        "enrich_cap": enrich_max,
        "authenticated": bool(client._token),
    }
    return snapshot


# --------------------------------------------------------------------------
# Analysis (pure function of a normalized snapshot)
# --------------------------------------------------------------------------

def _finding(fid, kind, label, tier, statement, evidence, competing,
             falsify):
    assert label in LABELS
    return {"id": fid, "kind": kind, "label": label,
            "confidence_tier": tier, "statement": statement,
            "evidence": evidence,
            "competing_explanations": competing,
            "would_falsify": falsify}


def _rate(numerator, denominator):
    return round(numerator / denominator, 4) if denominator else None


def _densest_window(events, window=BULK_WINDOW_SECONDS):
    """events: sorted [(ts, name)]. Return (count, start, end, names)."""
    best = (0, None, None, [])
    left = 0
    for right, (ts, _name) in enumerate(events):
        while ts - events[left][0] > window:
            left += 1
        count = right - left + 1
        if count > best[0]:
            best = (count, events[left][0], ts,
                    [n for _t, n in events[left:right + 1]])
    return best


def analyze_github_snapshot(snapshot):
    """Archaeology report. Pure, offline, strict-JSON-safe."""
    snap = normalize_snapshot(snapshot) if not (
        isinstance(snapshot, dict) and "excluded" in snapshot) else snapshot
    if isinstance(snap.get("repos"), list) and \
            len(snap["repos"]) > MAX_REPOS_HARD:
        # Pre-normalized snapshots get the same bound, labelled.
        snap = {**snap, "repos": snap["repos"][:MAX_REPOS_HARD],
                "truncated": True}
    repos = snap["repos"]
    n = len(repos)
    findings = []
    fid = [0]

    def add(kind, label, tier, statement, evidence, competing, falsify):
        fid[0] += 1
        findings.append(_finding(f"G{fid[0]:02d}", kind, label, tier,
                                 statement, evidence, competing, falsify))

    languages = Counter(r["language"] for r in repos if r["language"])
    add("inventory", "directly_present", "established",
        f"{n} public repo(s) in snapshot; coverage limits apply to "
        f"every account-level claim.",
        {"repos": n, "excluded": snap["excluded"],
         "partial": snap["partial"], "truncated": snap["truncated"],
         "languages": dict(languages.most_common(10)),
         "forks": sum(1 for r in repos if r["fork"]),
         "archived": sum(1 for r in repos if r["archived"])},
        ["snapshot collection was partial, truncated, or rate-limited",
         "private or deleted repos are invisible to public data"],
        ["a complete authenticated inventory with different counts"])

    # --- timeline concentration / alphabetical script -------------------
    events = sorted(
        (r["last_commit_at"] if r["last_commit_at"] is not None
         else r["pushed_at"], r["name"])
        for r in repos
        if (r["last_commit_at"] is not None or r["pushed_at"] is not None))
    bulk_present = False
    alpha_present = False
    if events:
        count, start, end, names = _densest_window(events)
        if count >= BULK_MIN_REPOS:
            bulk_present = True
            span = round(end - start, 1)
            add("bulk_window", "directly_present", "established",
                f"{count} repo(s) share last-activity timestamps within "
                f"a {span}s window. Timestamps are present; cause is "
                f"not established.",
                {"repos_in_window": count, "window_seconds": span,
                 "window_start": start, "window_end": end,
                 "share_of_dated": _rate(count, len(events))},
                ["snapshot or migration push touched many repos at once",
                 "bulk maintenance (license, CI, formatting, agent config)",
                 "account consolidation or import",
                 "coincidental clustering of ordinary work"],
                ["head-commit diffs in the window showing unrelated "
                 "feature work per repo",
                 "push-event records showing separate human sessions"])
            lowered = [name.casefold() for name in names]
            adjacent = sum(1 for a, b in zip(lowered, lowered[1:])
                           if a <= b)
            pairs = max(1, len(lowered) - 1)
            if count >= BULK_MIN_REPOS and adjacent == pairs:
                alpha_present = True
                add("alphabetical_script", "logically_established",
                    "established",
                    f"The {count} repos in the densest window were "
                    f"touched in alphabetical repo-name order within "
                    f"{span}s: a process iterated a sorted list. "
                    f"Purpose and operator are not established.",
                    {"repos_in_window": count, "window_seconds": span,
                     "adjacent_sorted_pairs": adjacent, "pairs": pairs},
                    ["a script or agent iterated a sorted repo list",
                     "an API client paginated in name order and wrote",
                     "manual work in alphabetical order (implausible at "
                     "this cadence, not impossible)"],
                    ["diffs/timestamps showing the order is an artifact "
                     "of collection, not of the original writes"])
    if not bulk_present:
        add("bulk_window", "insufficient_or_contradictory", "insufficient",
            "No bulk-touch window at the stated threshold "
            f"(>={BULK_MIN_REPOS} repos within {BULK_WINDOW_SECONDS}s) "
            "in dated repos. Absence of the pattern in this snapshot "
            "is not proof it never happened.",
            {"dated_repos": len(events)},
            ["activity genuinely spread out",
             "timestamps missing or collection partial"],
            ["a fuller snapshot with clustered last-activity times"])

    # --- provenance classes ---------------------------------------------
    imported = inplace = prov_unknown = 0
    for r in repos:
        if r["first_commit_at"] is None or r["created_at"] is None:
            prov_unknown += 1
        elif r["first_commit_at"] < r["created_at"] - 60:
            imported += 1
        else:
            inplace += 1
    if imported + inplace:
        add("provenance_classes", "logically_established", "established",
            f"First commit predates repo creation in {imported} of "
            f"{imported + inplace} dated repo(s): imported history vs "
            f"created-in-place. created_at is not project birth for "
            f"the imported class.",
            {"imported_history": imported, "created_in_place": inplace,
             "unknown": prov_unknown},
            ["history imported from elsewhere before repo creation",
             "author dates rewritten or preserved from an older system",
             "clock differences between original and hosting systems"],
            ["commit metadata showing first-commit dates are artifacts"])

    # --- authorship ------------------------------------------------------
    author_counts = Counter()
    sampled_repos = 0
    for r in repos:
        if r["authors"]:
            sampled_repos += 1
            for a in r["authors"]:
                author_counts[a] += 1
    bots = sorted(a for a in author_counts if _BOT_RE.search(a))
    if author_counts:
        multi = len(author_counts) > 1
        add("authorship", "directly_present", "established",
            f"{len(author_counts)} distinct author string(s) across "
            f"{sampled_repos} repo(s) with author data"
            + ("; multi-author corpus — single-writer stylometric "
               "attribution is invalid without per-commit separation."
               if multi else "."),
            {"distinct_authors": len(author_counts),
             "repos_with_author_data": sampled_repos,
             "bot_like_authors": bots[:20],
             "top_authors": author_counts.most_common(10)},
            ["one person under name variants plus automation",
             "multiple humans and/or agents sharing the account",
             "imported history carrying original authors"],
            ["per-commit records resolving strings to one writer"])
    else:
        add("authorship", "insufficient_or_contradictory", "insufficient",
            "No author data in snapshot; authorship structure unknown.",
            {"repos_with_author_data": 0},
            ["enrichment not run or rate-limited",
             "snapshot source did not collect authors"],
            ["an enriched snapshot with commit author data"])

    # --- metadata absence ------------------------------------------------
    no_desc = sum(1 for r in repos if not r["description"])
    license_known = [r for r in repos if r["license_known"]]
    no_license = sum(1 for r in license_known if not r["license_spdx"])
    readme_known = [r for r in repos if r["has_readme"] is not None]
    no_readme = sum(1 for r in readme_known if not r["has_readme"])
    add("metadata_absence", "directly_present", "established",
        "Metadata absence rates below. Silence is not admission, "
        "denial, consent, or intent; unknown is reported separately "
        "from absent.",
        {"no_description": no_desc,
         "no_description_rate": _rate(no_desc, n),
         "no_license_of_known": no_license,
         "license_known_repos": len(license_known),
         "no_license_rate": _rate(no_license, len(license_known)),
         "no_readme_of_known": no_readme,
         "readme_known_repos": len(readme_known),
         "no_readme_rate": _rate(no_readme, len(readme_known))},
        ["genre norms: terse or empty metadata is ordinary",
         "collection limits made fields unknown, not absent",
         "documentation lives in-repo rather than in metadata"],
        ["complete metadata showing fields present"])

    # --- description genre: boundary syntax, lexicon ---------------------
    descriptions = [r["description"] for r in repos if r["description"]]
    words = []
    for d in descriptions:
        words.extend(_WORD_RE.findall(d.lower()))
    boundary = sum(1 for d in descriptions if _BOUNDARY_RE.search(d))
    hedges = sum(1 for d in descriptions if _HEDGE_RE.search(d))
    first_person = sum(len(_FIRST_PERSON_RE.findall(d))
                       for d in descriptions)
    vocab = {w: words.count(w) for w in _BOUNDARY_VOCABULARY}
    lexicon = {w: words.count(w) for w in _EVIDENCE_LEXICON
               if words.count(w)}
    agency = {w: words.count(w) for w in _AGENCY_VERBS if words.count(w)}
    if descriptions:
        add("description_genre", "directly_present", "established",
            f"{len(descriptions)} description(s), {len(words)} words. "
            f"Boundary/negation clauses in {boundary}, hedges in "
            f"{hedges}, first-person markers {first_person}. "
            f"Architecture vocabulary counts: {vocab}. This describes "
            f"metadata genre, not a person (Carey guardrail).",
            {"descriptions": len(descriptions), "words": len(words),
             "mean_words": _rate(len(words), len(descriptions)),
             "boundary_clause_descriptions": boundary,
             "hedge_descriptions": hedges,
             "first_person_markers": first_person,
             "boundary_vocabulary": vocab,
             "evidence_lexicon_top": dict(
                 sorted(lexicon.items(), key=lambda kv: -kv[1])[:10]),
             "agency_verbs": agency},
            ["shared drafting templates (human or agent) produce the "
             "same surface patterns",
             "platform genre: nominalized product labels are the norm",
             "deliberate scope-limiting as documentation practice"],
            ["README/commit-message corpus showing a different genre "
             "at the content layer (leveling between layers)"])

    # --- validation stratification ---------------------------------------
    strata = Counter()
    for r in repos:
        if r["has_tests"] is None or r["has_ci"] is None:
            strata["unknown"] += 1
        elif r["has_tests"] and r["has_ci"]:
            strata["tests_and_ci"] += 1
        elif r["has_tests"]:
            strata["tests_only"] += 1
        elif r["has_ci"]:
            strata["ci_only"] += 1
        else:
            strata["neither"] += 1
    add("validation_stratification", "directly_present", "established",
        "Test/CI surface presence stratifies as below. Presence is "
        "not verification: tests may fail, CI may be stale, and a "
        "repo with neither may be a finished document. Independent "
        "review is not observable from metadata.",
        dict(strata),
        ["finished experiments need no test surface",
         "verification happens outside the repo (local, other CI)",
         "surface present but broken or abandoned"],
        ["running the suites and reading review history"])

    # --- naming genealogy --------------------------------------------------
    hyphenated = sum(1 for r in repos if "-" in r["name"])
    tokens = Counter()
    for r in repos:
        for token in re.split(r"[-_]", r["name"].lower()):
            if len(token) >= 3 and not token.isdigit():
                tokens[token] += 1
    families = {t: c for t, c in tokens.most_common(15) if c >= 3}
    add("naming_genealogy", "directly_present", "established",
        f"{hyphenated} of {n} repo name(s) are hyphenated compounds. "
        f"Repeated name tokens (family candidates) below; shared "
        f"tokens suggest evolution-by-copy families, they do not "
        f"prove shared code.",
        {"hyphenated": hyphenated, "hyphenated_rate": _rate(hyphenated, n),
         "family_tokens": families},
        ["evolution-by-copy: siblings forked/copied and renamed",
         "a naming convention without shared implementation",
         "generic domain vocabulary recurring independently"],
        ["code-similarity analysis showing no shared implementation"])

    pattern_presence = {
        "bulk_window": bulk_present,
        "alphabetical_script": alpha_present,
        "imported_history": imported > 0,
        "multi_author": len(author_counts) > 1,
        "metadata_absence": bool(no_desc or no_license or no_readme),
        "boundary_syntax": boundary > 0,
        "evidence_lexicon": bool(lexicon),
        "validation_stratification": bool(
            strata.get("tests_and_ci") and strata.get("neither")),
        "naming_genealogy": bool(families),
    }
    rates = {
        "no_description_rate": _rate(no_desc, n),
        "no_license_rate": _rate(no_license, len(license_known)),
        "no_readme_rate": _rate(no_readme, len(readme_known)),
        "hyphenated_rate": _rate(hyphenated, n),
        "boundary_clause_rate": _rate(boundary, len(descriptions)),
    }
    return {
        "kind": "github_archaeology",
        "subject": snap["subject"],
        "source": snap["source"],
        "collected_at": snap["collected_at"],
        "partial": snap["partial"],
        "truncated": snap["truncated"],
        "repos_analyzed": n,
        "guardrail": GUARDRAIL,
        "verdict": None,
        "findings": findings,
        "pattern_presence": pattern_presence,
        "rates": rates,
        "self_attack": {
            "note": "Descriptions may be template-drafted; every genre "
                    "pattern could be template, not cognition. "
                    "Alphabetical order establishes automation, not "
                    "purpose or operator. Validation signals are "
                    "surface presence. Coverage caps every "
                    "account-level claim.",
            "strongest_attack": "one ordinary cause — shared "
                                "drafting/automation templates — could "
                                "produce the genre, naming, and "
                                "bulk-touch patterns together; "
                                "convergence is not addition.",
        },
    }


# --------------------------------------------------------------------------
# Self-learning store (counts only, user-controlled, poison-capped)
# --------------------------------------------------------------------------

def _empty_store():
    return {"version": 1, "created_at": None, "updated_at": None,
            "field": {"subjects": 0, "repos": 0,
                      "pattern_subjects": {}, "rate_sums": {},
                      "rate_n": {}},
            "synthetic": {"subjects": 0, "pattern_subjects": {}},
            "confirmed_labels": {}}


def _clamp_count(value, cap=LEARNING_COUNT_CAP):
    count = _int_or_none(value)
    if count is None or count <= 0:
        return 0
    return min(count, cap)


def _sanitize_timestamp(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)) \
            or not math.isfinite(value) or value < 0:
        return None
    return float(value)


def _sanitize_pattern_subjects(mapping, subjects):
    clean = {}
    if isinstance(mapping, dict):
        for key in _DETECTORS:
            # One subject contributes at most one observation per
            # pattern, so a count above subjects is poisoned/corrupt
            # and is clamped, never trusted.
            count = _clamp_count(mapping.get(key), cap=subjects)
            if count:
                clean[key] = count
    return clean


def _sanitize_rates(rate_sums, rate_n, subjects):
    clean_n, clean_sums = {}, {}
    if isinstance(rate_n, dict):
        for key in _RATE_KEYS:
            count = _clamp_count(rate_n.get(key), cap=subjects)
            if count:
                clean_n[key] = count
    if isinstance(rate_sums, dict):
        for key, count in clean_n.items():
            value = rate_sums.get(key)
            if isinstance(value, bool) or \
                    not isinstance(value, (int, float)):
                continue
            if isinstance(value, float) and not math.isfinite(value):
                continue
            # Each observation is a rate in [0, 1], so the sum cannot
            # exceed n; clamp so the baseline mean can never exceed 1.
            clean_sums[key] = float(max(0, min(value, count)))
    return clean_sums, clean_n


def _sanitize_confirmed_labels(mapping):
    clean = {}
    if isinstance(mapping, dict):
        for detector in _DETECTORS:
            outcome = mapping.get(detector)
            if not isinstance(outcome, dict):
                continue
            entry = {field: _clamp_count(outcome.get(field))
                     for field in ("confirmed", "refuted")}
            if entry["confirmed"] or entry["refuted"]:
                clean[detector] = entry
    return clean


def _sanitize_learning_store(data):
    """Allowlist-only rebuild of a learning store.

    The store is counts only by design, so anything else found in it
    -- injected text/names, unknown keys, non-numeric or inconsistent
    counts -- is dropped or clamped on load, never echoed into a
    report or re-saved. Pattern counts cannot exceed subjects and
    rate sums cannot exceed their n (mean <= 1)."""
    store = _empty_store()
    if not isinstance(data, dict):
        return store
    store["created_at"] = _sanitize_timestamp(data.get("created_at"))
    store["updated_at"] = _sanitize_timestamp(data.get("updated_at"))
    for section_name in ("field", "synthetic"):
        raw = data.get(section_name)
        if not isinstance(raw, dict):
            continue
        section = store[section_name]
        subjects = _clamp_count(raw.get("subjects"))
        section["subjects"] = subjects
        section["pattern_subjects"] = _sanitize_pattern_subjects(
            raw.get("pattern_subjects"), subjects)
        if section_name == "field":
            section["repos"] = _clamp_count(
                raw.get("repos"), cap=subjects * MAX_REPOS_HARD)
            sums, ns = _sanitize_rates(
                raw.get("rate_sums"), raw.get("rate_n"), subjects)
            section["rate_sums"], section["rate_n"] = sums, ns
    store["confirmed_labels"] = _sanitize_confirmed_labels(
        data.get("confirmed_labels"))
    return store


def load_learning_store(path):
    """Return (store, error). Corrupt store is reported, not destroyed.
    A parseable store is sanitized to allowlisted counts on load."""
    path = Path(path)
    if not path.exists():
        return _empty_store(), None
    try:
        data = json.loads(path.read_text("utf-8"))
    except (OSError, ValueError, RecursionError) as exc:
        return _empty_store(), f"learning store unreadable: {exc}"
    if not isinstance(data, dict) or type(data.get("version")) is not int \
            or data.get("version") != 1:
        return _empty_store(), "learning store schema unrecognized"
    return _sanitize_learning_store(data), None


def _sanitize_counts(mapping, allowed_keys=None):
    clean = {}
    if isinstance(mapping, dict):
        for key, value in mapping.items():
            if not isinstance(key, str):
                continue
            if allowed_keys is not None and key not in allowed_keys:
                continue
            count = _clamp_count(value)
            if count:
                clean[key] = count
    return clean


def update_learning_store(store, report, confirmed_labels=None,
                          synthetic=False, now=None):
    """Fold one subject's report into counts. Poison caps: one subject
    contributes at most one observation per pattern and one rate
    observation per rate, regardless of repo count; confirmed labels
    are capped per detector per run and allowlisted. No text, no
    names, no subject identity is stored."""
    # Sanitize in place first: poisoned/injected content already in
    # the dict is dropped/clamped, never carried forward or re-saved.
    clean = _sanitize_learning_store(store)
    store.clear()
    store.update(clean)
    now = now if now is not None else time.time()
    if store["created_at"] is None:
        store["created_at"] = now
    store["updated_at"] = now
    section = store["synthetic" if synthetic else "field"]
    section["subjects"] = min(LEARNING_COUNT_CAP,
                               section["subjects"] + 1)
    if not synthetic:
        repos_seen = _clamp_count(report.get("repos_analyzed"),
                                  cap=MAX_REPOS_HARD)
        section["repos"] = min(section["subjects"] * MAX_REPOS_HARD,
                                section["repos"] + repos_seen)
        rate_sums = section.setdefault("rate_sums", {})
        rate_n = section.setdefault("rate_n", {})
        for key in _RATE_KEYS:
            value = (report.get("rates") or {}).get(key)
            if isinstance(value, (int, float)) and \
                    not isinstance(value, bool) and \
                    math.isfinite(value) and 0 <= value <= 1:
                rate_n[key] = min(section["subjects"],
                                  int(rate_n.get(key) or 0) + 1)
                rate_sums[key] = min(
                    float(rate_n[key]),
                    float(rate_sums.get(key) or 0) + value)
    pattern_subjects = section.setdefault("pattern_subjects", {})
    for key, present in (report.get("pattern_presence") or {}).items():
        if key in _DETECTORS and present:
            pattern_subjects[key] = min(
                section["subjects"],
                int(pattern_subjects.get(key) or 0) + 1)
    if confirmed_labels:
        labels = store.setdefault("confirmed_labels", {})
        for detector, outcome in confirmed_labels.items():
            if detector not in _DETECTORS or not isinstance(outcome, dict):
                continue
            entry = labels.setdefault(detector,
                                      {"confirmed": 0, "refuted": 0})
            for field in ("confirmed", "refuted"):
                count = _int_or_none(outcome.get(field)) or 0
                entry[field] = min(
                    LEARNING_COUNT_CAP,
                    int(entry.get(field) or 0) + max(
                        0, min(count, CONFIRMED_LABEL_CAP_PER_RUN)))
    return store


def save_learning_store(path, store):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(_sanitize_learning_store(store),
                              indent=2, allow_nan=False), "utf-8")
    tmp.replace(path)


def clear_learning_store(path):
    try:
        Path(path).unlink()
        return True
    except FileNotFoundError:
        return False


def baseline_comparison(store, report):
    """Compare current subject to field baseline counts. Labelled
    uncalibrated until n is sufficient; never a probability about a
    person, never a verdict."""
    store = _sanitize_learning_store(store)
    field = store["field"]
    subjects = field["subjects"]
    if subjects < BASELINE_PROVISIONAL_N:
        calibration = "uncalibrated"
    elif subjects < BASELINE_FIELD_N:
        calibration = "provisional"
    else:
        calibration = "field_baseline"
    pattern_rates = {}
    for key in _DETECTORS:
        seen = int(field["pattern_subjects"].get(key) or 0)
        pattern_rates[key] = {
            "subjects_with_pattern": seen,
            "baseline_rate": _rate(seen, subjects),
            "present_in_subject": bool(
                (report.get("pattern_presence") or {}).get(key)),
        }
    rate_means = {}
    for key, total in field["rate_sums"].items():
        count = int(field["rate_n"].get(key) or 0)
        if count:
            rate_means[key] = {
                "baseline_mean": round(float(total) / count, 4),
                "baseline_n": count,
                "subject_rate": (report.get("rates") or {}).get(key),
            }
    return {
        "baseline_subjects": subjects,
        "baseline_repos": field["repos"],
        "calibration": calibration,
        "method": "counts only; one subject = at most one observation "
                  "per pattern/rate per run; synthetic counts kept "
                  "separate; baseline describes prior subjects "
                  "analyzed with this tool, not GitHub as a whole",
        "pattern_rates": pattern_rates,
        "rate_means": rate_means,
        "synthetic_subjects": store["synthetic"]["subjects"],
        "confirmed_labels": _sanitize_counts(
            {k: (v.get("confirmed") or 0) for k, v in
             store["confirmed_labels"].items()
             if isinstance(v, dict)}, _DETECTORS),
    }


def default_learning_path():
    base = os.environ.get("XDG_DATA_HOME") or str(
        Path.home() / ".local" / "share")
    return Path(base) / "lacuna" / "learning.json"


def default_cache_dir():
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "lacuna" / "github"
