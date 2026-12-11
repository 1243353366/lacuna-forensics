"""Synthetic Ghost-in-the-Logs generator. Ground truth kept separate.

Plants: sequence gaps, heartbeat gaps, state contradictions, clock skew,
a manipulated duplicate, and one explainable (retention) gap. Synthetic
only: performance here is not real-world validation.
"""
from __future__ import annotations

import random

SOURCES = ("api", "db", "monitor")
SKEW = {"api": 12, "db": -45, "monitor": 3}  # applied offset, seconds
HEARTBEAT = 60


def generate(seed=7, n_events=60):
    rng = random.Random(seed)
    base = 1_700_000_000
    records, truth = [], {
        "seed": seed, "skew_applied_s": dict(SKEW),
        "sequence_gaps": [], "heartbeat_gaps": [],
        "state_contradictions": [], "explainable_gaps": [],
        "manipulated_duplicates": [],
    }
    seq = {s: 0 for s in SOURCES}

    def emit(source, true_ts, kind, event_id=None, state=None, after=None):
        seq[source] += 1
        rec = {"source": source, "seq": seq[source],
               "ts": true_ts + SKEW[source], "kind": kind}
        if event_id is not None:
            rec["event_id"] = event_id
        if state is not None:
            rec["state"] = state
        if after is not None:
            rec["after"] = after
        records.append(rec)
        return rec

    # heartbeats every 60s for the whole window, per source
    duration = n_events * 30
    for source in SOURCES:
        t = base
        while t <= base + duration:
            emit(source, t, "heartbeat")
            t += HEARTBEAT

    # transactions observed by api + db with agreeing state
    for i in range(n_events):
        t = base + 15 + i * 30
        state = rng.choice(["committed", "committed", "committed", "rolled_back"])
        emit("api", t, "transaction", f"tx-{i}", state)
        emit("db", t + 2, "transaction", f"tx-{i}", state,
             after=f"tx-{i-1}" if i else None)

    records.sort(key=lambda r: r["ts"])

    # --- plant damage (ground truth recorded, then records removed/flipped)
    def drop(pred, count):
        dropped, kept = [], []
        for r in records:
            if len(dropped) < count and pred(r):
                dropped.append(r)
            else:
                kept.append(r)
        records[:] = kept
        return dropped

    # 1. unexplained sequence gap in api (drop 3 consecutive api tx records)
    api_tx = [r for r in records if r["source"] == "api" and r["kind"] == "transaction"]
    victim = api_tx[len(api_tx) // 3: len(api_tx) // 3 + 3]
    truth["sequence_gaps"].append(
        {"source": "api", "missing_seq": sorted(r["seq"] for r in victim)})
    drop(lambda r: r in victim, 3)

    # 2. explainable gap in db (retention window supplied to analyzer)
    db_tx = [r for r in records if r["source"] == "db" and r["kind"] == "transaction"]
    victim2 = db_tx[5:7]
    truth["explainable_gaps"].append(
        {"source": "db", "missing_seq": sorted(r["seq"] for r in victim2)})
    win_start = min(r["ts"] for r in victim2) - 120
    win_end = max(r["ts"] for r in victim2) + 120
    truth["explainable_windows"] = [
        {"start": win_start, "end": win_end, "reason": "retention rotation (synthetic)"}]
    drop(lambda r: r in victim2, 2)

    # 3. heartbeat gap in monitor (drop 4 consecutive)
    mon_hb = [r for r in records if r["source"] == "monitor" and r["kind"] == "heartbeat"]
    victim3 = mon_hb[10:14]
    truth["heartbeat_gaps"].append(
        {"source": "monitor", "missing_seq": sorted(r["seq"] for r in victim3)})
    drop(lambda r: r in victim3, 4)

    # 4. state contradictions: flip db state for 3 transactions
    flips = [r for r in records if r["source"] == "db"
             and r["kind"] == "transaction"][20:23]
    for r in flips:
        r["state"] = "rolled_back" if r["state"] == "committed" else "committed"
        truth["state_contradictions"].append(r["event_id"])

    # 5. manipulated duplicate: same api seq, different state
    orig = next(r for r in records if r["source"] == "api"
                and r["kind"] == "transaction")
    forged = dict(orig)
    forged["state"] = "rolled_back" if orig["state"] == "committed" else "committed"
    forged["event_id"] = orig["event_id"] + "-copy"
    records.append(forged)
    truth["manipulated_duplicates"].append(
        {"source": "api", "seq": orig["seq"]})

    rng.shuffle(records)  # arrival order is not event order
    return records, truth
