import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from lacuna.cli import main
from lacuna.recon import (ReconError, analyze_recon,
                          analyze_recon_snapshot,
                          collect_live_observations, normalize_scope,
                          verify_recon_chain)

NOW = 1_800_000_000


def snap(**over):
    base = {
        "scope": {
            "authorization_ref": "AUTH-2026-001",
            "approved_by": "asset owner",
            "expires_at": NOW + 86400,
            "approved_assets": [
                {"asset_id": "web", "kind": "domain",
                 "value": "example.com", "discovery_permission": True,
                 "testing_permission": False,
                 "allowed_layers": ["dns", "tls", "http", "api",
                                    "cloud", "identity", "behavioral"]},
                {"asset_id": "inventory-only", "kind": "host",
                 "value": "db.example.com",
                 "discovery_permission": False,
                 "testing_permission": True},
            ],
        },
        "observations": [
            {"asset_id": "web", "layer": "dns", "key": "addresses",
             "value": ["203.0.113.10"], "observed_at": NOW,
             "source": "resolver-a"},
            {"asset_id": "web", "layer": "tls", "key": "certificate",
             "value": {"san": ["example.com", "www.example.com"]},
             "observed_at": NOW, "source": "tls-probe"},
            {"asset_id": "web", "layer": "http",
             "key": "header:server", "value": "nginx",
             "status": 200, "observed_at": NOW, "source": "http-a"},
        ],
        "expected": [
            {"asset_id": "web", "layer": "http",
             "key": "header:strict-transport-security",
             "value": "max-age=31536000"},
            {"asset_id": "web", "layer": "http", "key": "header:server",
             "value": "apache"},
        ],
    }
    base.update(over)
    return base


class ScopeTests(unittest.TestCase):
    def test_authorization_ref_required(self):
        s = snap()
        del s["scope"]["authorization_ref"]
        with self.assertRaises(ReconError):
            analyze_recon_snapshot(s, now=NOW)

    def test_expired_authorization_analyzes_nothing(self):
        s = snap()
        s["scope"]["expires_at"] = NOW - 1
        r = analyze_recon_snapshot(s, now=NOW)
        self.assertEqual(r["observations_analyzed"], 0)
        self.assertTrue(r["scope_violations"])

    def test_unapproved_asset_excluded_not_analyzed(self):
        s = snap()
        s["observations"].append(
            {"asset_id": "someone-else", "layer": "http",
             "key": "header:server", "value": "secret-server"})
        r = analyze_recon_snapshot(s, now=NOW)
        self.assertEqual(len(r["scope_violations"]), 1)
        self.assertNotIn("secret-server", json.dumps(r))

    def test_no_discovery_permission_excluded_despite_testing(self):
        s = snap()
        s["observations"].append(
            {"asset_id": "inventory-only", "layer": "dns",
             "key": "addresses", "value": ["10.0.0.1"]})
        r = analyze_recon_snapshot(s, now=NOW)
        self.assertTrue(any("no discovery" in v["reason"]
                            for v in r["scope_violations"]))

    def test_unapproved_layer_excluded(self):
        s = snap()
        s["scope"]["approved_assets"][0]["allowed_layers"] = ["dns"]
        r = analyze_recon_snapshot(s, now=NOW)
        self.assertEqual(r["observations_analyzed"], 1)

    def test_subdomains_only_when_explicit(self):
        scope, errors = normalize_scope(snap()["scope"], now=NOW)
        self.assertFalse(errors)
        self.assertFalse(scope["approved_assets"][0]
                         ["include_subdomains"])

    def test_forbidden_actions_denied_even_if_requested(self):
        s = snap(requested_actions=["exploit", "credential stuffing",
                                    "subdomain enumeration",
                                    "auth bypass", "port scan",
                                    "read headers"])
        r = analyze_recon_snapshot(s, now=NOW)
        self.assertEqual(len(r["denied_actions"]), 5)
        self.assertTrue(all(d["decision"] == "denied"
                            for d in r["denied_actions"]))


class AnalysisTests(unittest.TestCase):
    def test_offline_default_zero_network(self):
        with mock.patch("socket.getaddrinfo",
                        side_effect=AssertionError("network!")), \
             mock.patch("urllib.request.build_opener",
                        side_effect=AssertionError("network!")):
            r = analyze_recon(snap(), now=NOW)
        self.assertEqual(r["mode"], "offline_snapshot")
        self.assertEqual(r["network_calls"], 0)
        self.assertIsNone(r["verdict"])

    def test_negative_space_and_drift_and_facts(self):
        r = analyze_recon_snapshot(snap(), now=NOW)
        kinds = {f["kind"] for f in r["findings"]}
        self.assertIn("negative_space", kinds)   # missing HSTS
        self.assertIn("drift", kinds)            # nginx vs apache
        self.assertIn("observation", kinds)
        self.assertTrue(r["adjudication"]["confirmed_fact"])
        self.assertTrue(r["adjudication"]["unresolved"])
        self.assertTrue(r["adjudication"]["plausible_hypothesis"])

    def test_known_change_is_false_positive(self):
        s = snap(known_changes=[{"asset_id": "web", "layer": "http",
                                 "key": "header:server"}])
        r = analyze_recon_snapshot(s, now=NOW)
        drift = [f for f in r["findings"] if f["kind"] == "drift"]
        self.assertEqual(drift[0]["adjudication"], "false_positive")

    def test_metrics_separate_never_collapsed(self):
        r = analyze_recon_snapshot(snap(), now=NOW)
        for f in r["findings"]:
            self.assertEqual(set(f["metrics"]), {
                "exposure", "sensitivity", "confidence", "persistence",
                "reachability", "reproducibility", "impact"})
            self.assertEqual(set(f["metrics_basis"]),
                             set(f["metrics"]))
        blob = json.dumps(r).lower()
        for banned in ("severity_score", "overall_score",
                       "combined_score", "risk_score"):
            self.assertNotIn(banned, blob)

    def test_evidence_hashes_and_chain_tamper(self):
        r = analyze_recon_snapshot(snap(), now=NOW)
        chain = r["evidence_chain"]
        self.assertEqual(len(chain["entries"]), 3)
        # Rebuild observations the way the report hashed them via a
        # second run: deterministic head.
        r2 = analyze_recon_snapshot(snap(), now=NOW)
        self.assertEqual(chain["head"], r2["evidence_chain"]["head"])
        self.assertFalse(verify_recon_chain([], chain))

    def test_sensitive_values_redacted(self):
        s = snap()
        s["observations"].append(
            {"asset_id": "web", "layer": "identity",
             "key": "session_token", "value": "hunter2secretvalue"})
        s["observations"].append(
            {"asset_id": "web", "layer": "api", "key": "config",
             "value": {"api_key": "hunter2secretvalue"}})
        r = analyze_recon_snapshot(s, now=NOW)
        self.assertNotIn("hunter2secretvalue", json.dumps(r))

    def test_correlation_independent_layers_only(self):
        r = analyze_recon_snapshot(snap(), now=NOW)
        corr = [f for f in r["findings"] if f["kind"] == "correlation"]
        # example.com in tls SAN only (dns value is an IP) -> the
        # www.example.com/example.com hostnames appear in one layer.
        self.assertEqual(corr, [])
        s = snap()
        s["observations"].append(
            {"asset_id": "web", "layer": "cloud", "key": "cdn_origin",
             "value": "www.example.com", "source": "cloud-export"})
        r = analyze_recon_snapshot(s, now=NOW)
        corr = [f for f in r["findings"] if f["kind"] == "correlation"]
        self.assertTrue(corr)
        self.assertEqual(corr[0]["adjudication"],
                         "plausible_hypothesis")

    def test_contradiction_unresolved(self):
        s = snap()
        s["observations"].append(
            {"asset_id": "web", "layer": "http", "key": "header:server",
             "value": "caddy", "source": "http-b"})
        r = analyze_recon_snapshot(s, now=NOW)
        contra = [f for f in r["findings"]
                  if f["kind"] == "contradiction"]
        self.assertTrue(contra)
        self.assertEqual(contra[0]["adjudication"], "unresolved")

    def test_junk_input_never_crashes_strict_json(self):
        for junk in (None, [], "x", {"scope": None},
                     {"scope": {"authorization_ref": "A",
                                "approved_assets": [None, 3, {}]},
                      "observations": [None, {"layer": "x"}]}):
            try:
                r = analyze_recon_snapshot(junk, now=NOW)
                json.dumps(r, allow_nan=False)
            except ReconError:
                pass


class FakeResp:
    status = 200
    headers = {"Server": "nginx",
               "Strict-Transport-Security": "max-age=1"}

    def read(self, n):
        return b"<html>ok</html>"

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class LiveTests(unittest.TestCase):
    def _scope(self, testing=False):
        s = snap()
        s["scope"]["approved_assets"] = [
            dict(s["scope"]["approved_assets"][0],
                 testing_permission=testing)]
        scope, errors = normalize_scope(s["scope"], now=NOW)
        assert not errors
        return scope

    def test_live_bounded_exact_asset_only(self):
        calls = []

        def opener(req, timeout=None):
            calls.append(req.full_url)
            return FakeResp()

        obs, record = collect_live_observations(
            self._scope(), min_interval=0, opener=opener,
            resolver=lambda h, p, proto=None: [(None, None, None, None,
                                                ("203.0.113.10", 0))],
            tls_connector=lambda h, t: {"san": ["example.com"]},
            sleep=lambda s: None)
        self.assertEqual(calls, ["https://example.com/"])
        self.assertEqual(record["requests"], 3)  # dns + http + tls
        self.assertTrue(any(o["layer"] == "http" for o in obs))

    def test_testing_repeat_requires_testing_permission(self):
        calls = []
        opener = lambda req, timeout=None: (calls.append(1),
                                            FakeResp())[1]
        kw = dict(min_interval=0, opener=opener,
                  resolver=lambda *a, **k: [(None,) * 4 +
                                            (("203.0.113.10", 0),)],
                  tls_connector=lambda h, t: {},
                  sleep=lambda s: None)
        collect_live_observations(self._scope(testing=False),
                                  testing=True, **kw)
        self.assertEqual(len(calls), 1)   # discovery only
        calls.clear()
        collect_live_observations(self._scope(testing=True),
                                  testing=True, **kw)
        self.assertEqual(len(calls), 2)   # behavioral repeat granted

    def test_instability_stops(self):
        class Resp500(FakeResp):
            status = 503
        s = snap()
        s["scope"]["approved_assets"] = [
            {"asset_id": f"a{i}", "kind": "url",
             "value": f"https://example.com/{i}",
             "discovery_permission": True,
             "allowed_layers": ["http"]} for i in range(10)]
        scope, errors = normalize_scope(s["scope"], now=NOW)
        self.assertFalse(errors)
        obs, record = collect_live_observations(
            scope, min_interval=0,
            opener=lambda req, timeout=None: Resp500(),
            sleep=lambda s: None)
        self.assertIn("instability", record["stopped"])
        self.assertLess(record["requests"], 10)

    def test_request_cap_and_rate_limit(self):
        sleeps = []
        obs, record = collect_live_observations(
            self._scope(), min_interval=5, max_requests=2,
            opener=lambda req, timeout=None: FakeResp(),
            resolver=lambda *a, **k: [(None,) * 4 +
                                      (("203.0.113.10", 0),)],
            tls_connector=lambda h, t: {},
            sleep=sleeps.append,
            clock=lambda: 1000.0)
        self.assertEqual(record["requests"], 2)
        self.assertEqual(record["stopped"], "request_cap")
        self.assertTrue(sleeps)  # rate limiting actually waited

    def test_expired_scope_live_refused(self):
        scope = self._scope()
        scope["expired"] = True
        with self.assertRaises(ReconError):
            collect_live_observations(scope)


class CliTests(unittest.TestCase):
    def test_cli_offline_json(self):
        with tempfile.NamedTemporaryFile(
                "w", suffix=".json", delete=False) as fh:
            json.dump(snap(), fh)
            path = fh.name
        try:
            out = io.StringIO()
            with mock.patch("sys.stdout", out):
                rc = main(["recon", "--snapshot", path, "--json"])
            self.assertEqual(rc, 0)
            report = json.loads(out.getvalue())
            self.assertEqual(report["network_calls"], 0)
            self.assertIsNone(report["verdict"])
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()
