"""GitHub archaeology tests: mocked API, no live network."""
import json
import os
import sys
import tempfile
import unittest
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lacuna.cli import main
from lacuna.engine import LABELS
from lacuna.github import (GitHubClient, GitHubError, _RedirectGuard,
                           analyze_github_snapshot, baseline_comparison,
                           clear_learning_store, fetch_github_snapshot,
                           load_learning_store, normalize_snapshot,
                           save_learning_store, update_learning_store)


def repo(name, **kw):
    base = {"name": name, "full_name": f"someone/{name}",
            "owner": {"login": "someone"}, "private": False,
            "description": "evidence research tool, never decides",
            "language": "Python", "created_at": "2026-01-01T00:00:00Z",
            "pushed_at": "2026-06-01T00:00:00Z", "license": None}
    base.update(kw)
    return base


def mock_client(routes, **kw):
    calls = []

    def opener(url, headers):
        calls.append((url, dict(headers)))
        for suffix, response in routes.items():
            if suffix in url:
                status, hdrs, body = response
                return status, hdrs, json.dumps(body).encode()
        return 404, {}, b'{"message":"Not Found"}'

    client = GitHubClient(opener=opener, token=kw.pop("token", None), **kw)
    client.calls = calls
    return client


class FetchTests(unittest.TestCase):
    def test_user_fetch_pagination_cap_and_truncation(self):
        page1 = [repo(f"r{i:03d}") for i in range(100)]
        client = mock_client({"/users/someone/repos": (
            200, {"x-ratelimit-remaining": "59"}, page1)})
        snap = fetch_github_snapshot(username="someone", client=client,
                                     max_repos=50, enrich_max=0)
        self.assertEqual(len(snap["repos"]), 50)
        self.assertTrue(snap["truncated"])
        self.assertFalse(snap["partial"])
        self.assertTrue(all(u.startswith("https://api.github.com/")
                            for u, _ in client.calls))

    def test_single_repo_any_author(self):
        client = mock_client({"/repos/octocat/hello": (
            200, {}, repo("hello", full_name="octocat/hello",
                          owner={"login": "octocat"}))})
        snap = fetch_github_snapshot(repo="octocat/hello", client=client,
                                     enrich_max=0)
        self.assertEqual(snap["subject"],
                         {"type": "repo", "name": "octocat/hello"})
        self.assertEqual(snap["repos"][0]["owner"], "octocat")

    def test_rate_limit_partial_not_crash(self):
        client = mock_client({"/users/someone/repos": (
            403, {"x-ratelimit-remaining": "0",
                  "x-ratelimit-reset": "1700000000"},
            {"message": "API rate limit exceeded"})})
        snap = fetch_github_snapshot(username="someone", client=client,
                                     enrich_max=0)
        self.assertTrue(snap["partial"])
        self.assertEqual(snap["repos"], [])
        self.assertIn("403", snap["collection"]["stopped_reason"])
        report = analyze_github_snapshot(snap)
        self.assertIsNone(report["verdict"])

    def test_404_and_malformed_and_bad_names_clean(self):
        client = mock_client({})
        with self.assertRaises(GitHubError):
            fetch_github_snapshot(username="ghost", client=client)
        for bad in ("../etc", "a b", "-lead", ""):
            with self.assertRaises(GitHubError):
                fetch_github_snapshot(username=bad, client=mock_client({}))
        with self.assertRaises(GitHubError):
            fetch_github_snapshot(repo="a/b/c", client=mock_client({}))

    def test_malformed_json_clean(self):
        def opener(url, headers):
            return 200, {}, b"not json{"
        client = GitHubClient(opener=opener, token=None)
        with self.assertRaises(GitHubError):
            fetch_github_snapshot(username="someone", client=client)

    def test_token_header_only_never_in_snapshot_or_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            client = mock_client({"/users/someone/repos": (
                200, {"x-ratelimit-remaining": "59"}, [repo("a")])},
                token="SECRET-VALUE", cache_dir=tmp)
            snap = fetch_github_snapshot(username="someone", client=client,
                                         enrich_max=0)
            self.assertEqual(client.calls[0][1].get("Authorization"),
                             "Bearer SECRET-VALUE")
            self.assertNotIn("SECRET-VALUE", json.dumps(snap))
            for path in Path(tmp).rglob("*"):
                if path.is_file():
                    self.assertNotIn("SECRET-VALUE",
                                     path.read_text("utf-8"))
            # Second fetch served from cache: no new request.
            snap2 = fetch_github_snapshot(username="someone",
                                          client=client, enrich_max=0)
            self.assertEqual(len(client.calls), 1)
            self.assertEqual(snap2["collection"]["cache_hits"], 1)

    def test_redirect_requires_https_and_strips_authorization(self):
        guard = _RedirectGuard()
        req = urllib.request.Request(
            "https://api.github.com/users/someone/repos",
            headers={"Authorization": "Bearer SECRET-VALUE",
                     "Accept": "application/vnd.github+json"})
        # Same-host http downgrade is refused, not followed.
        with self.assertRaises(GitHubError):
            guard.redirect_request(
                req, None, 302, "Found", {},
                "http://api.github.com/users/someone/repos")
        with self.assertRaises(GitHubError):
            guard.redirect_request(
                req, None, 302, "Found", {},
                "https://evil.example/users/someone/repos")
        # Even a same-host https redirect drops Authorization.
        new_req = guard.redirect_request(
            req, None, 302, "Found", {},
            "https://api.github.com/repositories/1")
        all_headers = {**new_req.headers, **new_req.unredirected_hdrs}
        self.assertNotIn("authorization",
                         {k.lower() for k in all_headers})
        self.assertNotIn("SECRET-VALUE", json.dumps(all_headers))

    def test_future_cache_entry_is_not_fresh(self):
        with tempfile.TemporaryDirectory() as tmp:
            client = mock_client({"/users/someone/repos": (
                200, {"x-ratelimit-remaining": "59"}, [repo("a")])},
                cache_dir=tmp, now=lambda: 1_000_000)
            fetch_github_snapshot(username="someone", client=client,
                                  enrich_max=0)
            self.assertEqual(len(client.calls), 1)
            # Rewrite the cache entry with a future fetched_at: the
            # next fetch must hit the network, not serve it as fresh.
            for path in Path(tmp).glob("*.json"):
                data = json.loads(path.read_text("utf-8"))
                data["fetched_at"] = 1_000_000 + 10 * 365 * 24 * 3600
                path.write_text(json.dumps(data), "utf-8")
            snap = fetch_github_snapshot(username="someone",
                                         client=client, enrich_max=0)
            self.assertEqual(len(client.calls), 2)
            self.assertEqual(snap["collection"]["cache_hits"], 0)

    def test_enrichment_authors_and_surface(self):
        routes = {
            "/users/someone/repos": (200, {}, [repo("a")]),
            "/commits": (200, {}, [
                {"commit": {"author": {"name": "Human",
                                       "date": "2026-06-01T00:00:00Z"}},
                 "author": {"login": "human"}},
                {"commit": {"author": {"name": "dependabot[bot]",
                                       "date": "2026-01-02T00:00:00Z"}},
                 "author": {"login": "dependabot[bot]"}}]),
            "/contents": (200, {}, [{"name": "README.md"},
                                    {"name": "tests"}]),
        }
        snap = fetch_github_snapshot(username="someone",
                                     client=mock_client(routes),
                                     enrich_max=1)
        record = snap["repos"][0]
        self.assertEqual(set(record["authors"]),
                         {"human", "dependabot[bot]"})
        self.assertTrue(record["has_readme"])
        self.assertTrue(record["has_tests"])
        self.assertFalse(record["has_ci"])  # no .github in root listing


class AnalysisTests(unittest.TestCase):
    def snapshot(self, repos):
        return normalize_snapshot({"repos": repos})

    def test_alphabetical_script_detection(self):
        repos = []
        for i, name in enumerate(
                ["alpha-x", "beta-x", "gamma-x", "delta-x", "eps-x",
                 "zeta-x"]):
            repos.append(repo(
                name, last_commit_date=f"2026-11-03T21:00:{i * 5:02d}Z"))
        # Names above are not alphabetical in time order; sort them.
        repos.sort(key=lambda r: r["name"])
        for i, r in enumerate(repos):
            r["last_commit_date"] = f"2026-11-03T21:00:{i * 5:02d}Z"
        report = analyze_github_snapshot(self.snapshot(repos))
        kinds = {f["kind"]: f for f in report["findings"]}
        self.assertIn("alphabetical_script", kinds)
        self.assertEqual(kinds["alphabetical_script"]["label"],
                         "logically_established")
        self.assertTrue(report["pattern_presence"]["bulk_window"])

    def test_bulk_without_alphabetical_order(self):
        names = ["zeta", "alpha", "mid", "beta", "omega", "kappa"]
        repos = [repo(n, last_commit_date=f"2026-11-03T21:00:{i * 5:02d}Z")
                 for i, n in enumerate(names)]
        report = analyze_github_snapshot(self.snapshot(repos))
        kinds = [f["kind"] for f in report["findings"]]
        self.assertIn("bulk_window", kinds)
        self.assertNotIn("alphabetical_script", kinds)

    def test_multi_author_and_provenance_and_absence(self):
        repos = [
            repo("a", authors=["human", "dependabot[bot]"],
                 first_commit_date="2025-12-01T00:00:00Z",
                 description=None, has_readme=False, has_tests=True,
                 has_ci=True),
            repo("b", authors=["human"], has_readme=True,
                 has_tests=False, has_ci=False),
        ]
        report = analyze_github_snapshot(self.snapshot(repos))
        kinds = {f["kind"]: f for f in report["findings"]}
        self.assertIn("single-writer", kinds["authorship"]["statement"])
        self.assertEqual(
            kinds["provenance_classes"]["evidence"]["imported_history"], 1)
        self.assertEqual(
            kinds["metadata_absence"]["evidence"]["no_description"], 1)
        strata = kinds["validation_stratification"]["evidence"]
        self.assertEqual(strata["tests_and_ci"], 1)
        self.assertEqual(strata["neither"], 1)

    def test_private_excluded_and_adversarial_metadata(self):
        repos = [
            repo("pub", description="émojis 🐿️ " * 500),
            repo("secret", private=True),
            {"name": 12345},
            "junk",
            repo("weird", description=None, authors=[123, None, "x" * 500],
                 topics="notalist", created_at="not-a-date",
                 license={"spdx_id": "MIT"}),
        ]
        snap = self.snapshot(repos)
        self.assertEqual(snap["excluded"].get("private_excluded"), 1)
        report = analyze_github_snapshot(snap)
        json.dumps(report, allow_nan=False)  # strict JSON
        self.assertIsNone(report["verdict"])
        for f in report["findings"]:
            self.assertIn(f["label"], LABELS)
            self.assertTrue(f["competing_explanations"])
            self.assertTrue(f["would_falsify"])
        pub = [r for r in snap["repos"] if r["name"] == "pub"][0]
        self.assertTrue(pub["description_truncated"])
        self.assertLessEqual(len(pub["description"]), 2000)

    def test_private_truthy_and_visibility_excluded_counted(self):
        repos = [repo("pub"),
                 repo("a", private=1),
                 repo("b", private="true"),
                 repo("c", private=False, visibility="private"),
                 repo("d", private=False, visibility=" Private "),
                 repo("e", private=False, visibility="public")]
        snap = self.snapshot(repos)
        self.assertEqual([r["name"] for r in snap["repos"]],
                         ["pub", "e"])
        self.assertEqual(snap["excluded"].get("private_excluded"), 4)

    def test_offline_snapshot_repo_cap_labelled(self):
        snap = self.snapshot([repo(f"r{i}") for i in range(1005)])
        self.assertEqual(len(snap["repos"]), 1000)
        self.assertTrue(snap["truncated"])
        self.assertEqual(snap["excluded"].get("snapshot_cap_exceeded"), 5)
        report = analyze_github_snapshot(snap)
        self.assertTrue(report["truncated"])
        self.assertEqual(report["repos_analyzed"], 1000)

    def test_offline_snapshot_formats(self):
        for raw in ([repo("a")], {"repos": [repo("a")]},
                    {"subject": {"type": "user", "name": "someone"},
                     "repos": [repo("a")], "partial": True}):
            report = analyze_github_snapshot(normalize_snapshot(raw))
            self.assertEqual(report["repos_analyzed"], 1)


class LearningTests(unittest.TestCase):
    def report(self, repos=None):
        return analyze_github_snapshot(normalize_snapshot(
            {"repos": repos or [repo("a"), repo("b")]}))

    def test_update_counts_only_and_baseline_labels(self):
        store, error = load_learning_store("/nonexistent-dir/x.json")
        self.assertIsNone(error)
        base = baseline_comparison(store, self.report())
        self.assertEqual(base["calibration"], "uncalibrated")
        self.assertEqual(base["baseline_subjects"], 0)
        update_learning_store(store, self.report())
        base = baseline_comparison(store, self.report())
        self.assertEqual(base["baseline_subjects"], 1)
        dumped = json.dumps(store)
        self.assertNotIn("someone", dumped)  # no identity/text stored
        self.assertNotIn("evidence research", dumped)

    def test_poison_cap_one_subject_one_observation(self):
        store, _ = load_learning_store("/nonexistent-dir/x.json")
        many = [repo(f"r{i}", description=None) for i in range(500)]
        update_learning_store(store, self.report(many),
                              confirmed_labels={
                                  "bulk_window": {"confirmed": 9999,
                                                  "refuted": -5},
                                  "evil_detector": {"confirmed": 50}})
        field = store["field"]
        self.assertEqual(field["subjects"], 1)
        self.assertEqual(field["rate_n"]["no_description_rate"], 1)
        self.assertEqual(
            store["confirmed_labels"]["bulk_window"]["confirmed"], 10)
        self.assertNotIn("evil_detector", store["confirmed_labels"])

    def test_synthetic_separate_from_field(self):
        store, _ = load_learning_store("/nonexistent-dir/x.json")
        update_learning_store(store, self.report(), synthetic=True)
        self.assertEqual(store["field"]["subjects"], 0)
        self.assertEqual(store["synthetic"]["subjects"], 1)

    def test_poisoned_store_sanitized_on_load(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "learning.json"
            path.write_text(json.dumps({
                "version": 1, "created_at": "SECRETNAME",
                "owner_name": "SECRETNAME",
                "field": {"subjects": 2, "repos": 999999,
                          "note": "SECRETNAME",
                          "pattern_subjects": {"bulk_window": 999,
                                               "SECRETNAME": 5},
                          "rate_sums": {"no_description_rate": 999,
                                        "SECRETNAME": 1},
                          "rate_n": {"no_description_rate": 2,
                                     "SECRETNAME": 2}},
                "synthetic": {"subjects": 1,
                              "pattern_subjects": {"multi_author": 50}},
                "confirmed_labels": {
                    "bulk_window": {"confirmed": 3,
                                    "refuted": "SECRETNAME",
                                    "note": "SECRETNAME"},
                    "SECRETNAME": {"confirmed": 99}},
            }), "utf-8")
            store, error = load_learning_store(path)
            self.assertIsNone(error)
            self.assertNotIn("SECRETNAME", json.dumps(store))
            field = store["field"]
            self.assertEqual(field["pattern_subjects"]["bulk_window"], 2)
            self.assertLessEqual(field["repos"], 2 * 1000)
            base = baseline_comparison(store, self.report())
            self.assertNotIn("SECRETNAME", json.dumps(base))
            self.assertLessEqual(
                base["pattern_rates"]["bulk_window"]["baseline_rate"], 1)
            self.assertLessEqual(
                base["rate_means"]["no_description_rate"]
                ["baseline_mean"], 1)
            # Sanitized store re-saves clean.
            save_learning_store(path, store)
            self.assertNotIn("SECRETNAME", path.read_text("utf-8"))

    def test_save_load_clear_and_corrupt(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "learning.json"
            store, _ = load_learning_store(path)
            update_learning_store(store, self.report())
            save_learning_store(path, store)
            loaded, error = load_learning_store(path)
            self.assertIsNone(error)
            self.assertEqual(loaded["field"]["subjects"], 1)
            self.assertTrue(clear_learning_store(path))
            self.assertFalse(clear_learning_store(path))
            path.write_text("{corrupt", "utf-8")
            store, error = load_learning_store(path)
            self.assertIsNotNone(error)
            self.assertEqual(store["field"]["subjects"], 0)
            self.assertTrue(path.exists())  # corrupt file not destroyed


class CliTests(unittest.TestCase):
    def test_cli_snapshot_offline_and_clear_learning(self):
        with tempfile.TemporaryDirectory() as tmp:
            snap_path = Path(tmp) / "snap.json"
            snap_path.write_text(json.dumps([repo("a"), repo("b")]),
                                 "utf-8")
            learn = Path(tmp) / "learning.json"
            rc = main(["github", "--snapshot", str(snap_path),
                       "--learn-store", str(learn), "--json"])
            self.assertEqual(rc, 0)
            self.assertTrue(learn.exists())
            rc = main(["github", "--clear-learning",
                       "--learn-store", str(learn)])
            self.assertEqual(rc, 0)
            self.assertFalse(learn.exists())

    def test_cli_requires_one_source(self):
        with self.assertRaises(SystemExit):
            main(["github"])
        with self.assertRaises(SystemExit):
            main(["github", "someone", "--repo", "a/b"])


if __name__ == "__main__":
    unittest.main()
