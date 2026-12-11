"""Authorized reconnaissance intelligence — offline by default.

Six layers, kept separate so a hypothesis can never promote itself:

1. Asset intelligence   approved scope, explicit per asset
2. Observation engine   supplied snapshot (default, zero network), or
                        bounded live DNS/TLS/HTTP/API reads of the
                        exact approved assets only
3. Correlation engine   cross-layer links, independent sources only
4. Anomaly engine       drift vs baseline/prior, negative space
5. Evidence engine      SHA-256 per observation + hash chain
6. Adjudication engine  confirmed facts / plausible hypotheses /
                        false positives (explained) / unresolved

Hard bounds, not preferences:

- No asset, no observation. Scope is explicit per asset, with an
  authorization reference and optional expiry. Observations naming
  unapproved assets or unapproved layers are excluded and recorded,
  never analyzed.
- Discovery permission != testing permission. Discovery is one
  bounded read of the exact declared asset. Testing (repeat /
  variant / behavioral comparison requests) needs its own grant.
  Neither grant ever authorizes exploitation, credential attacks,
  account or subdomain/path enumeration, authentication bypass, or
  port scanning; those requested actions are denied and recorded
  even if a snapshot asks for them.
- Offline snapshot mode is the default and makes zero network calls.
  Live mode must be requested explicitly, is sequential, rate- and
  request-capped, timeout-bounded, refuses redirects out of scope,
  and stops on instability (repeated 5xx / timeouts).
- Metrics (exposure, sensitivity, confidence, persistence,
  reachability, reproducibility, impact) are reported separately
  with their basis. There is no combined severity score.
- ``verdict`` is always ``None``. A configuration discrepancy is not
  a vulnerability, and no finding claims one.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict

from .engine import canonical, parse_ts, sha256_text

LAYERS = ("dns", "tls", "http", "api", "cloud", "identity", "behavioral")
ASSET_KINDS = ("domain", "host", "url", "api", "cloud", "identity")
MAX_ASSETS = 500
MAX_OBSERVATIONS = 5000
MAX_STRING = 500
MAX_LIVE_REQUESTS = 100
DEFAULT_MIN_INTERVAL = 1.0     # seconds between live requests
DEFAULT_TIMEOUT = 10.0
INSTABILITY_THRESHOLD = 3      # consecutive 5xx/timeouts -> stop
MAX_BODY_BYTES = 65536         # live HTTP body read cap (hashed, not kept)

FORBIDDEN_ACTIONS = frozenset({
    "exploit", "exploitation", "credential_attack", "credential_stuffing",
    "password_spraying", "brute_force", "account_enumeration",
    "subdomain_enumeration", "path_enumeration", "directory_brute_force",
    "auth_bypass", "authentication_bypass", "port_scan", "port_scanning",
    "vulnerability_exploitation", "session_hijacking", "data_exfiltration",
})
_SENSITIVE_KEY = re.compile(
    r"(?i)(authorization|cookie|token|secret|password|passwd|api[_-]?key|"
    r"session|credential|private[_-]?key)")
_HOST_RE = re.compile(r"(?i)\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b")

GUARDRAIL = (
    "Authorized reconnaissance only: explicit approved scope per asset, "
    "discovery permission separate from testing permission, offline "
    "snapshot by default. No exploitation, credential attacks, "
    "enumeration, authentication bypass, or port scanning — ever, "
    "under either permission. A configuration discrepancy is not a "
    "vulnerability. Metrics are separate, never collapsed into one "
    "severity score. Verdict: none."
)


class ReconError(ValueError):
    """Unusable snapshot/scope; CLI turns this into a clean error."""


def _s(value, cap=MAX_STRING):
    if value is None or isinstance(value, bool):
        return None
    text = value if isinstance(value, str) else str(value)
    text = text.strip()
    return text[:cap] if text else None


def _clean(value, depth=0):
    """Strict-JSON-safe bounded copy; sensitive values redacted."""
    if depth > 20:
        return None
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, str):
        return value[:MAX_STRING]
    if isinstance(value, dict):
        out = {}
        for k, v in list(value.items())[:100]:
            key = str(k)[:200]
            if _SENSITIVE_KEY.search(key) and v is not None:
                out[key] = {"redacted": True,
                            "sha256_prefix": sha256_text(str(v))[:16]}
            else:
                out[key] = _clean(v, depth + 1)
        return out
    if isinstance(value, (list, tuple)):
        return [_clean(v, depth + 1) for v in list(value)[:200]]
    return str(value)[:MAX_STRING]


def _host_of(value):
    if not value:
        return None
    text = str(value).strip().lower()
    if "://" in text:
        text = urllib.parse.urlparse(text).hostname or ""
    else:
        text = text.split("/")[0].split(":")[0]
    return text.rstrip(".") or None


# ---------------------------------------------------------------- scope

def normalize_scope(raw, now=None):
    """Validate explicit approved scope. Returns (scope, errors).

    An asset without discovery permission is inventory only: it may be
    listed, never observed. Testing permission never implies discovery
    and discovery never implies testing."""
    errors = []
    if not isinstance(raw, dict):
        return None, ["scope must be an object with approved_assets"]
    auth_ref = _s(raw.get("authorization_ref"))
    if not auth_ref:
        errors.append("scope.authorization_ref is required: recon "
                      "without a named authorization is not authorized")
    expires = parse_ts(raw.get("expires_at")) \
        if raw.get("expires_at") is not None else None
    if raw.get("expires_at") is not None and expires is None:
        errors.append("scope.expires_at is unusable")
    now = time.time() if now is None else now
    expired = expires is not None and expires < now
    assets, seen = [], set()
    raw_assets = raw.get("approved_assets")
    if not isinstance(raw_assets, list) or not raw_assets:
        errors.append("scope.approved_assets must be a non-empty list")
        raw_assets = []
    for i, a in enumerate(raw_assets[:MAX_ASSETS]):
        if not isinstance(a, dict):
            errors.append(f"approved_assets[{i}] is not an object")
            continue
        asset_id = _s(a.get("asset_id"), 200)
        kind = _s(a.get("kind"), 50)
        value = _s(a.get("value"))
        if not asset_id or not value:
            errors.append(f"approved_assets[{i}] needs asset_id and value")
            continue
        if asset_id in seen:
            errors.append(f"duplicate asset_id {asset_id!r}")
            continue
        seen.add(asset_id)
        if kind not in ASSET_KINDS:
            errors.append(f"asset {asset_id!r} kind must be one of "
                          f"{ASSET_KINDS}, got {kind!r}")
            continue
        layers = a.get("allowed_layers")
        if layers is None:
            layers = list(LAYERS)
        elif not isinstance(layers, list) or \
                any(l not in LAYERS for l in layers):
            errors.append(f"asset {asset_id!r} allowed_layers must be a "
                          f"subset of {LAYERS}")
            continue
        assets.append({
            "asset_id": asset_id, "kind": kind, "value": value,
            "host": _host_of(value),
            "discovery_permission": a.get("discovery_permission") is True,
            "testing_permission": a.get("testing_permission") is True,
            "allowed_layers": list(layers),
            "include_subdomains":
                a.get("include_subdomains") is True,
        })
    if len(raw_assets) > MAX_ASSETS:
        errors.append(f"approved_assets capped at {MAX_ASSETS}")
    scope = {"authorization_ref": auth_ref, "expires_at": expires,
             "expired": expired, "approved_assets": assets,
             "approved_by": _s(raw.get("approved_by"), 200)}
    return scope, errors


def _asset_for(scope, asset_id, host_hint=None):
    for a in scope["approved_assets"]:
        if asset_id and a["asset_id"] == asset_id:
            return a
    if asset_id:
        return None  # named but unapproved: no host-hint fallback
    if host_hint:
        host = _host_of(host_hint)
        for a in scope["approved_assets"]:
            if not a["host"] or not host:
                continue
            if host == a["host"]:
                return a
            if a["include_subdomains"] and \
                    host.endswith("." + a["host"]):
                return a
    return None


def _denied_actions(snapshot):
    denied = []
    for action in snapshot.get("requested_actions") or []:
        name = _s(action, 100)
        if not name:
            continue
        norm = re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")
        if norm in FORBIDDEN_ACTIONS or any(
                f in norm for f in ("exploit", "brute", "bypass",
                                    "credential", "enumeration",
                                    "port_scan")):
            denied.append({"action": name, "decision": "denied",
                           "reason": "forbidden under both discovery "
                                     "and testing permission"})
    return denied


# ---------------------------------------------------------- observations

def _normalize_observations(raw_list, scope, errors, violations, label):
    out = []
    if raw_list is None:
        return out
    if not isinstance(raw_list, list):
        errors.append(f"{label} must be a list")
        return out
    for i, o in enumerate(raw_list[:MAX_OBSERVATIONS]):
        if not isinstance(o, dict):
            errors.append(f"{label}[{i}] is not an object")
            continue
        asset_id = _s(o.get("asset_id"), 200)
        layer = _s(o.get("layer"), 50)
        key = _s(o.get("key"), 200)
        if layer not in LAYERS or not key:
            errors.append(f"{label}[{i}] needs layer in {LAYERS} and key")
            continue
        asset = _asset_for(scope, asset_id, o.get("host") or o.get("value")
                           if layer in ("dns", "tls") else None)
        if asset is None:
            violations.append({
                "asset_id": asset_id, "layer": layer, "key": key,
                "reason": "asset not in approved scope; excluded, "
                          "not analyzed"})
            continue
        if not asset["discovery_permission"]:
            violations.append({
                "asset_id": asset["asset_id"], "layer": layer, "key": key,
                "reason": "asset has no discovery permission; excluded"})
            continue
        if layer not in asset["allowed_layers"]:
            violations.append({
                "asset_id": asset["asset_id"], "layer": layer, "key": key,
                "reason": f"layer {layer!r} not approved for this asset"})
            continue
        value = _clean(o.get("value"))
        if _SENSITIVE_KEY.search(key) and value is not None:
            value = {"redacted": True,
                     "sha256_prefix": sha256_text(str(o.get("value")))[:16]}
        obs = {
            "asset_id": asset["asset_id"], "layer": layer, "key": key,
            "value": value,
            "observed_at": parse_ts(o.get("observed_at")),
            "source": _s(o.get("source"), 200) or "snapshot",
            "method": _s(o.get("method"), 100) or "supplied",
            "status": o.get("status") if isinstance(o.get("status"), int)
                      and not isinstance(o.get("status"), bool) else None,
        }
        obs["evidence_sha256"] = sha256_text(canonical(
            {k: obs[k] for k in ("asset_id", "layer", "key", "value",
                                 "observed_at", "source", "method",
                                 "status")}))
        out.append(obs)
    if len(raw_list) > MAX_OBSERVATIONS:
        errors.append(f"{label} capped at {MAX_OBSERVATIONS}")
    return out


def _evidence_chain(observations):
    head, entries = "0" * 64, []
    for obs in observations:
        head = sha256_text(head + obs["evidence_sha256"])
        entries.append({"asset_id": obs["asset_id"], "layer": obs["layer"],
                        "key": obs["key"],
                        "evidence_sha256": obs["evidence_sha256"],
                        "chain_sha256": head})
    return {"algorithm": "sha256", "entries": entries, "head": head,
            "note": "hash proves handling after capture, not truth of "
                    "the captured material"}


def verify_recon_chain(observations, chain):
    return _evidence_chain(observations)["head"] == (chain or {}).get("head")


# --------------------------------------------------------------- metrics

def _metrics(obs_group, prior_group, kind):
    """Seven separate measurements with basis. Never collapsed."""
    layers = {o["layer"] for o in obs_group}
    sources = {(o["layer"], o["source"]) for o in obs_group}
    keys = " ".join(o["key"] for o in obs_group).lower()
    public = any(o["layer"] in ("dns", "tls", "http", "api")
                 for o in obs_group)
    sensitive = any(w in keys for w in
                    ("auth", "token", "cookie", "admin", "internal",
                     "staging", "debug", "secret", "session", "oauth",
                     "password", "private"))
    statuses = [o["status"] for o in obs_group if o["status"] is not None]
    reachable = (1.0 if any(200 <= s < 400 for s in statuses)
                 else 0.5 if statuses else 0.5)
    prior_times = [o["observed_at"] for o in prior_group
                   if o["observed_at"] is not None]
    cur_times = [o["observed_at"] for o in obs_group
                 if o["observed_at"] is not None]
    persistence = 0.0
    if prior_group:
        persistence = min(1.0, 0.5 + 0.1 * len(prior_group))
    basis = {}
    def m(name, value, why):
        basis[name] = why
        return round(max(0.0, min(1.0, value)), 3)
    metrics = {
        "exposure": m("exposure", 0.9 if public else 0.4,
                      "publicly observable layer" if public else
                      "supplied/internal layer"),
        "sensitivity": m("sensitivity", 0.9 if sensitive else 0.3,
                         "auth/admin/internal-shaped key" if sensitive
                         else "ordinary configuration key"),
        "confidence": m("confidence",
                        min(1.0, 0.4 + 0.2 * len(sources)
                            + 0.1 * len(layers)),
                        f"{len(sources)} independent layer/source "
                        f"pair(s), {len(layers)} layer(s); repetition "
                        "from one source counts once"),
        "persistence": m("persistence", persistence,
                         f"{len(prior_group)} prior observation(s)"
                         + (f", earliest prior ts {min(prior_times)}"
                            if prior_times else "")),
        "reachability": m("reachability", reachable,
                          f"statuses {statuses}" if statuses else
                          "no status recorded; unknown, scored mid"),
        "reproducibility": m("reproducibility",
                             min(1.0, 0.3 + 0.25 * len(obs_group)),
                             f"{len(obs_group)} observation(s) of this "
                             "finding; independent re-observation "
                             "raises this"),
        "impact": m("impact", 0.8 if sensitive and public else
                    0.5 if sensitive or public else 0.2,
                    "consequence if the discrepancy is real; not a "
                    "vulnerability claim"),
    }
    return metrics, basis


# -------------------------------------------------------------- findings

_ORDINARY = [
    "the baseline/expectation is stale or wrong",
    "a legitimate deployment or configuration change explains it",
    "caching, CDN, or proxy behavior differs by vantage point",
    "the observation was captured mid-change or from a stale source",
]


def _finding(fid, kind, asset_id, statement, adjudication, label,
             obs_group, prior_group, falsifiers):
    metrics, basis = _metrics(obs_group, prior_group, kind)
    return {
        "id": fid, "kind": kind, "asset_id": asset_id,
        "statement": statement,
        "adjudication": adjudication,   # confirmed_fact |
                                        # plausible_hypothesis |
                                        # false_positive | unresolved
        "label": label,
        "evidence_sha256": [o["evidence_sha256"] for o in obs_group],
        "layers": sorted({o["layer"] for o in obs_group}),
        "metrics": metrics, "metrics_basis": basis,
        "competing_explanations": list(_ORDINARY),
        "would_falsify": falsifiers,
        "verdict": None,
    }


def analyze_recon_snapshot(snapshot, now=None):
    """Offline analysis of a supplied recon snapshot. Zero network."""
    if not isinstance(snapshot, dict):
        raise ReconError("snapshot must be a JSON object")
    scope, errors = normalize_scope(snapshot.get("scope"), now=now)
    if scope is None or errors:
        raise ReconError("; ".join(errors or ["invalid scope"]))
    violations, obs_errors = [], []
    if scope["expired"]:
        violations.append({"asset_id": None, "layer": None, "key": None,
                           "reason": "authorization expired; nothing "
                                     "observed or analyzed"})
        observations, prior, expected = [], [], []
    else:
        observations = _normalize_observations(
            snapshot.get("observations"), scope, obs_errors, violations,
            "observations")
        prior = _normalize_observations(
            snapshot.get("prior_observations"), scope, obs_errors,
            violations, "prior_observations")
        expected = _normalize_observations(
            snapshot.get("expected"), scope, obs_errors, violations,
            "expected")
    known_changes = snapshot.get("known_changes") or []
    explained = set()
    if isinstance(known_changes, list):
        for c in known_changes[:500]:
            if isinstance(c, dict):
                explained.add((_s(c.get("asset_id"), 200),
                               _s(c.get("layer"), 50),
                               _s(c.get("key"), 200)))

    def index(obs_list):
        idx = defaultdict(list)
        for o in obs_list:
            idx[(o["asset_id"], o["layer"], o["key"])].append(o)
        return idx
    cur, pri, exp = index(observations), index(prior), index(expected)
    findings, n = [], 0

    def add(*args):
        nonlocal n
        n += 1
        findings.append(_finding(f"recon-{n}", *args))

    # Drift / anomaly vs baseline and prior; negative space.
    for key3 in sorted(set(cur) | set(exp)):
        asset_id, layer, key = key3
        cur_obs, exp_obs = cur.get(key3, []), exp.get(key3, [])
        pri_obs = pri.get(key3, [])
        cur_vals = {canonical(o["value"]) for o in cur_obs}
        exp_vals = {canonical(o["value"]) for o in exp_obs}
        is_explained = key3 in explained
        if exp_obs and not cur_obs:
            add("negative_space", asset_id,
                f"Expected {layer} {key} for {asset_id} was not "
                "observed (absence against an explicit expectation; "
                "no expectation, no inference).",
                "false_positive" if is_explained else "unresolved",
                "insufficient_or_contradictory",
                exp_obs, pri_obs,
                ["a fresh authorized observation showing the expected "
                 "value", "evidence the expectation was retired"])
        elif cur_obs and exp_obs and cur_vals != exp_vals:
            add("drift", asset_id,
                f"{layer} {key} for {asset_id} differs from the "
                "approved baseline expectation.",
                "false_positive" if is_explained
                else "plausible_hypothesis",
                "plausible_explanation", cur_obs, pri_obs,
                ["an approved change record covering this value",
                 "re-observation matching the baseline"])
        elif cur_obs and not exp_obs and expected:
            add("unexpected_observation", asset_id,
                f"{layer} {key} for {asset_id} was observed but is "
                "absent from the baseline inventory (possible shadow "
                "asset/configuration, or a stale baseline).",
                "false_positive" if is_explained
                else "plausible_hypothesis",
                "plausible_explanation", cur_obs, pri_obs,
                ["baseline updated through approved change control",
                 "evidence the observation is a capture artifact"])
        if len(cur_vals) > 1:
            add("contradiction", asset_id,
                f"Conflicting {layer} {key} values for {asset_id} in "
                "the same snapshot; ordering/state cannot be "
                "established from this alone.",
                "unresolved", "insufficient_or_contradictory",
                cur_obs, pri_obs,
                ["timestamped re-observation from independent sources"])
        # Drift vs prior even without a baseline.
        pri_vals = {canonical(o["value"]) for o in pri_obs}
        if cur_obs and pri_obs and cur_vals != pri_vals \
                and not exp_obs:
            add("drift", asset_id,
                f"{layer} {key} for {asset_id} changed since the "
                "prior observation.",
                "false_positive" if is_explained
                else "plausible_hypothesis",
                "plausible_explanation", cur_obs, pri_obs,
                ["an approved change record", "re-observation matching "
                 "the prior value"])

    # Confirmed facts: in-scope observations themselves, stated plainly.
    for key3 in sorted(cur):
        asset_id, layer, key = key3
        add("observation", asset_id,
            f"Observed {layer} {key} for {asset_id} "
            f"({len(cur[key3])} record(s), hashed). Presence is "
            "established; meaning is not.",
            "confirmed_fact", "directly_present",
            cur[key3], pri.get(key3, []),
            ["evidence the capture was fabricated or misattributed "
             "to this asset"])

    # Cross-layer correlation: shared hostnames across independent
    # layers/sources. Repetition from one source counts once.
    host_layers = defaultdict(set)
    host_obs = defaultdict(list)
    for o in observations:
        text = canonical(o["value"]).lower()
        for host in set(_HOST_RE.findall(text)):
            host_layers[host].add((o["layer"], o["source"]))
            host_obs[host].append(o)
    for host in sorted(host_layers):
        pairs = host_layers[host]
        layers = {l for l, _ in pairs}
        if len(layers) >= 2 and len(pairs) >= 2:
            asset_id = host_obs[host][0]["asset_id"]
            add("correlation", asset_id,
                f"Hostname {host} appears across independent layers "
                f"{sorted(layers)}; this supports an infrastructure "
                "relationship hypothesis, not identity or ownership.",
                "plausible_hypothesis", "plausible_explanation",
                host_obs[host], [],
                ["evidence the mentions share one copied source",
                 "evidence the hostname is a generic provider name"])

    buckets = {b: [f["id"] for f in findings if f["adjudication"] == b]
               for b in ("confirmed_fact", "plausible_hypothesis",
                         "false_positive", "unresolved")}
    return {
        "guardrail": GUARDRAIL,
        "mode": "offline_snapshot",
        "network_calls": 0,
        "scope": scope,
        "assets_inventoried": len(scope["approved_assets"]),
        "observations_analyzed": len(observations),
        "prior_observations": len(prior),
        "expected_observations": len(expected),
        "scope_violations": violations,
        "denied_actions": _denied_actions(snapshot),
        "errors": obs_errors,
        "evidence_chain": _evidence_chain(observations),
        "findings": findings,
        "adjudication": buckets,
        "metrics_note": "exposure/sensitivity/confidence/persistence/"
                        "reachability/reproducibility/impact are "
                        "separate disclosed heuristics with basis; "
                        "never collapsed, no severity score",
        "verdict": None,
    }


# ------------------------------------------------------------ live reads

class _ScopeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, scope):
        self.scope = scope
        self.refused = []

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        host = _host_of(newurl)
        if _asset_for(self.scope, None, host) is None:
            self.refused.append(newurl[:MAX_STRING])
            return None        # do not follow out of scope
        return super().redirect_request(req, fp, code, msg, headers,
                                        newurl)


def collect_live_observations(scope, *, min_interval=DEFAULT_MIN_INTERVAL,
                              timeout=DEFAULT_TIMEOUT,
                              max_requests=MAX_LIVE_REQUESTS,
                              testing=False, opener=None,
                              resolver=None, tls_connector=None,
                              sleep=time.sleep, clock=time.monotonic):
    """Bounded live reads of exact approved assets only.

    Sequential, rate-capped, request-capped, stops on instability.
    Discovery: one DNS/TLS/HTTP/API read per approved asset/layer.
    Testing (repeat behavioral read) only with testing_permission
    per asset AND testing=True. Cloud/identity/behavioral layers are
    snapshot-only; live collection never invents endpoints, paths,
    subdomains, or ports beyond the declared asset value.
    Returns (observations, collection_record)."""
    if scope.get("expired"):
        raise ReconError("authorization expired; live collection refused")
    if not scope.get("authorization_ref"):
        raise ReconError("authorization_ref required for live collection")
    max_requests = max(0, min(int(max_requests), MAX_LIVE_REQUESTS))
    min_interval = max(0.0, float(min_interval))
    observations, record = [], {
        "mode": "live_bounded", "requests": 0, "stopped": None,
        "refused_redirects": [], "skipped": []}
    last = [None]
    instability = [0]

    def gate():
        if record["requests"] >= max_requests:
            record["stopped"] = "request_cap"
            return False
        if instability[0] >= INSTABILITY_THRESHOLD:
            record["stopped"] = "instability: repeated 5xx/timeouts; " \
                                "stopped to avoid harming the service"
            return False
        if last[0] is not None:
            wait = min_interval - (clock() - last[0])
            if wait > 0:
                sleep(wait)
        last[0] = clock()
        record["requests"] += 1
        return True

    def note_status(status):
        if status is not None and status >= 500:
            instability[0] += 1
        elif status is not None:
            instability[0] = 0

    def emit(asset, layer, key, value, status=None, method="live"):
        observations.append({
            "asset_id": asset["asset_id"], "layer": layer, "key": key,
            "value": value, "observed_at": time.time(),
            "source": "live_collection", "method": method,
            "status": status})

    for asset in scope["approved_assets"]:
        if record["stopped"]:
            break
        if not asset["discovery_permission"]:
            record["skipped"].append(
                {"asset_id": asset["asset_id"],
                 "reason": "no discovery permission"})
            continue
        host = asset["host"]
        layers = asset["allowed_layers"]
        repeats = 2 if (testing and asset["testing_permission"]) else 1
        for _ in range(repeats):
            if record["stopped"]:
                break
            if "dns" in layers and host:
                if not gate():
                    break
                try:
                    infos = (resolver or socket.getaddrinfo)(
                        host, None, proto=socket.IPPROTO_TCP)
                    addrs = sorted({i[4][0] for i in infos})
                    emit(asset, "dns", "addresses", addrs, method="dns")
                    instability[0] = 0
                except (OSError, UnicodeError) as exc:
                    instability[0] += 1
                    emit(asset, "dns", "resolution_error",
                         type(exc).__name__, method="dns")
            url = asset["value"] if "://" in asset["value"] else \
                (f"https://{host}/" if host else None)
            if url and ("http" in layers or "api" in layers):
                layer = "api" if asset["kind"] == "api" else "http"
                if layer in layers:
                    if not gate():
                        break
                    handler = _ScopeRedirectHandler(scope)
                    open_fn = opener or urllib.request.build_opener(
                        handler).open
                    req = urllib.request.Request(
                        url, method="GET",
                        headers={"User-Agent": "Lacuna-Recon/0.1 "
                                               "(authorized; bounded)"})
                    try:
                        with open_fn(req, timeout=timeout) as resp:
                            body = resp.read(MAX_BODY_BYTES + 1)
                            status = getattr(resp, "status", 200)
                            headers = {k.lower(): v for k, v in
                                       resp.headers.items()}
                        note_status(status)
                        emit(asset, layer, "status", status,
                             status=status, method="http_get")
                        for h in ("server", "strict-transport-security",
                                  "content-security-policy",
                                  "x-content-type-options",
                                  "cache-control"):
                            if h in headers:
                                emit(asset, layer, f"header:{h}",
                                     headers[h][:MAX_STRING],
                                     status=status, method="http_get")
                        emit(asset, layer, "body_sha256",
                             hashlib.sha256(body).hexdigest(),
                             status=status, method="http_get")
                    except urllib.error.HTTPError as exc:
                        note_status(exc.code)
                        emit(asset, layer, "status", exc.code,
                             status=exc.code, method="http_get")
                    except (OSError, ValueError) as exc:
                        instability[0] += 1
                        emit(asset, layer, "fetch_error",
                             type(exc).__name__, method="http_get")
                    record["refused_redirects"].extend(handler.refused)
            if "tls" in layers and host and \
                    (asset["value"].startswith("https://")
                     or asset["kind"] in ("domain", "host")):
                if not gate():
                    break
                try:
                    cert = (tls_connector or _fetch_cert)(host, timeout)
                    emit(asset, "tls", "certificate", cert, method="tls")
                    instability[0] = 0
                except (OSError, ssl.SSLError, ValueError) as exc:
                    instability[0] += 1
                    emit(asset, "tls", "tls_error",
                         type(exc).__name__, method="tls")
        for layer in ("cloud", "identity", "behavioral"):
            if layer in layers:
                record["skipped"].append(
                    {"asset_id": asset["asset_id"], "layer": layer,
                     "reason": "snapshot-only layer; live collection "
                               "does not invent endpoints"})
    return observations, record


def _fetch_cert(host, timeout):
    ctx = ssl.create_default_context()
    with socket.create_connection((host, 443), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            cert = tls.getpeercert()
            return {
                "subject": str(cert.get("subject"))[:MAX_STRING],
                "issuer": str(cert.get("issuer"))[:MAX_STRING],
                "not_after": cert.get("notAfter"),
                "san": [v for k, v in cert.get("subjectAltName", ())
                        if k == "DNS"][:50],
                "tls_version": tls.version(),
            }


def analyze_recon(snapshot, *, live=False, testing=False, now=None,
                  **live_kwargs):
    """Offline by default. live=True adds bounded collection of the
    exact approved assets, then the same offline adjudication."""
    if not isinstance(snapshot, dict):
        raise ReconError("snapshot must be a JSON object")
    if not live:
        return analyze_recon_snapshot(snapshot, now=now)
    scope, errors = normalize_scope(snapshot.get("scope"), now=now)
    if scope is None or errors:
        raise ReconError("; ".join(errors or ["invalid scope"]))
    collected, record = collect_live_observations(
        scope, testing=testing, **live_kwargs)
    merged = dict(snapshot)
    merged["observations"] = list(snapshot.get("observations") or []) \
        + collected
    report = analyze_recon_snapshot(merged, now=now)
    report["mode"] = "live_bounded_plus_offline_adjudication"
    report["network_calls"] = record["requests"]
    report["collection"] = record
    return report
