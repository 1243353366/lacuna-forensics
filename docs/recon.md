# Authorized reconnaissance intelligence

Active reconnaissance asks how an externally accessible system
responds to controlled interactions — and, more interestingly, where
what an organization *believes* it exposes disagrees with what its
infrastructure actually exposes. That is only legitimate on assets
you own or have explicit permission to assess. This engine enforces
that in code, not in a prompt.

## Six layers

1. **Asset intelligence** — approved scope, explicit per asset:
   `asset_id`, `kind` (domain/host/url/api/cloud/identity), `value`,
   allowed layers, and a named `authorization_ref` (required) with
   optional expiry. Subdomains are in scope only with
   `include_subdomains: true`.
2. **Observation engine** — DNS, TLS, HTTP, API, cloud, identity, and
   behavioral observations. **Offline snapshot mode is the default
   and makes zero network calls.** Live mode (`--live`) reads only
   the exact declared assets: sequential, rate-limited
   (`--min-interval`, default 1s), request-capped, timeout-bounded,
   redirects out of scope refused, and it stops on instability
   (3 consecutive 5xx/timeouts). Cloud/identity/behavioral are
   snapshot-only; live collection never invents endpoints, paths,
   subdomains, or ports.
3. **Correlation engine** — shared hostnames across independent
   layers/sources support an infrastructure-relationship hypothesis.
   Repetition from one source counts once.
4. **Anomaly engine** — drift vs the approved baseline and vs prior
   observations, unexpected observations (possible shadow
   configuration or a stale baseline), contradictions, and
   **negative space**: expected records/headers/auth requirements
   that are absent. No expectation, no inference.
5. **Evidence engine** — SHA-256 per observation plus a hash chain
   over the observation set. A hash proves handling after capture,
   not truth of the captured material.
6. **Adjudication engine** — every finding is a `confirmed_fact`
   (presence observed, hashed), a `plausible_hypothesis`,
   a `false_positive` (explained by a supplied known-change record),
   or `unresolved`, with ordinary competing explanations first and
   falsifiers. The investigator may develop hypotheses; it may not
   promote its own hypotheses into facts.

## Discovery permission != testing permission

- **Discovery** = one bounded read of the exact declared asset.
- **Testing** = behavioral repeat/variant comparison reads; needs
  per-asset `testing_permission` *and* `--testing`.
- **Neither ever authorizes** exploitation, credential attacks,
  account/subdomain/path enumeration, authentication bypass, or port
  scanning. Requested actions in those classes are denied and
  recorded even if a snapshot asks for them. Permission to inventory
  is not permission to exploit.

Observations naming unapproved assets, unapproved layers, or assets
without discovery permission are excluded and recorded as scope
violations — never analyzed. Expired authorization analyzes nothing
and refuses live collection.

## Metrics, never collapsed

Each finding carries exposure, sensitivity, confidence, persistence,
reachability, reproducibility, and impact as separate disclosed
heuristics (0–1) with their basis. There is no combined severity
score; a low-confidence/high-impact discrepancy and a
high-confidence/low-impact one must not look the same.

## Snapshot format

```json
{
  "scope": {
    "authorization_ref": "AUTH-2026-001",
    "approved_by": "asset owner",
    "expires_at": "2027-01-01T00:00:00Z",
    "approved_assets": [
      {"asset_id": "web", "kind": "domain", "value": "example.com",
       "discovery_permission": true, "testing_permission": false,
       "allowed_layers": ["dns", "tls", "http"]}
    ]
  },
  "observations": [
    {"asset_id": "web", "layer": "http", "key": "header:server",
     "value": "nginx", "status": 200, "source": "http-a",
     "observed_at": "2026-12-11T20:00:00Z"}
  ],
  "expected": [
    {"asset_id": "web", "layer": "http",
     "key": "header:strict-transport-security",
     "value": "max-age=31536000"}
  ],
  "prior_observations": [],
  "known_changes": [
    {"asset_id": "web", "layer": "http", "key": "header:server"}
  ]
}
```

```bash
PYTHONPATH=src python3 -m lacuna recon --snapshot recon.json          # offline
PYTHONPATH=src python3 -m lacuna recon --snapshot recon.json --live   # bounded
PYTHONPATH=src python3 -m lacuna recon --snapshot recon.json --json
```

Sensitive-shaped keys/values (tokens, cookies, credentials, API
keys) are redacted to a hash prefix before hashing or reporting.

## Honest limits

- A configuration discrepancy is not a vulnerability; no finding
  claims one, and `verdict` is always `null`.
- Live DNS/TLS/HTTP reads are ordinary client requests to the exact
  approved asset; they still disclose the collector's address to that
  asset (see `docs/leak-taxonomy.md` — visiting-layer leaks apply to
  the investigator too).
- Metrics are disclosed heuristics, not calibrated rates.
  False-positive/false-negative rates are UNTESTED against real
  estates; tests use synthetic snapshots and mocked live transports.
- Authorization is asserted by the operator via
  `authorization_ref`; the engine enforces scope consistency, it
  cannot verify the underlying permission.
