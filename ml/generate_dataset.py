"""Deterministic synthetic authentication batch generator with hidden scenario labels."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

import numpy as np

GENERATOR_VERSION = "sim-v1.0"
BASE_SEED = 20261218


@dataclass(frozen=True)
class SimulatedEvent:
    id: uuid.UUID
    event_ref: str
    occurred_at: datetime
    source_ip: str
    user_ref: str
    asset_ref: str
    outcome: str
    scenario_id: str
    scenario_family: str
    label: int | None  # 1 = suspicious, 0 = benign, None = ordinary background


@dataclass(frozen=True)
class SimulatedBatch:
    batch_index: int
    partition: str  # "train" | "val" | "test"
    seed: int
    events: list[SimulatedEvent]
    positive_scenario_ids: set[str]
    negative_scenario_ids: set[str]


def _partition_for_batch(idx: int) -> str:
    if idx < 18:
        return "train"
    if idx < 24:
        return "val"
    return "test"


def generate_batch(batch_index: int, base_seed: int = BASE_SEED) -> SimulatedBatch:
    """Generate one realistic simulated day/batch with >= 22 candidate alert windows."""
    partition = _partition_for_batch(batch_index)
    seed = base_seed + batch_index * 997
    rng = np.random.default_rng(seed)

    # Disjoint user account pool prefix per partition to prevent any entity leakage
    pool_prefix = {"train": "tr", "val": "va", "test": "te"}[partition]
    day_start = datetime(2026, 11, 1, 8, 0, 0, tzinfo=timezone.utc) + timedelta(days=batch_index)

    events: list[SimulatedEvent] = []
    pos_scenarios: set[str] = set()
    neg_scenarios: set[str] = set()
    ev_counter = 0

    def add_ev(ts: datetime, ip: str, user: str, asset: str, outcome: str, sc_id: str, fam: str, label: int | None):
        nonlocal ev_counter
        ev_counter += 1
        events.append(
            SimulatedEvent(
                id=uuid.uuid5(uuid.NAMESPACE_DNS, f"{batch_index}-{ev_counter}"),
                event_ref=f"b{batch_index:02d}-{ev_counter:04d}",
                occurred_at=ts,
                source_ip=ip,
                user_ref=user,
                asset_ref=asset,
                outcome=outcome,
                scenario_id=sc_id,
                scenario_family=fam,
                label=label,
            )
        )

    # Generate 24 candidate-producing scenarios per batch (mix of benign and suspicious with overlapping counts)
    for slot in range(24):
        window_base = day_start + timedelta(minutes=slot * 10)
        ip = f"10.{batch_index}.{slot // 10}.{(slot % 10) + 10}"
        sc_id = f"b{batch_index:02d}-sc{slot:02d}"
        asset = "payroll" if rng.random() < 0.42 else "portal"

        # Assign scenario family BEFORE generating events
        r = rng.random()
        if r < 0.30:
            # Benign typing mistake or expired saved credential (overlapping timing & counts)
            label = 0
            neg_scenarios.add(sc_id)
            fam = "benign_mistyped_or_stale"
            u = f"{pool_prefix}_u_{batch_index}_{slot}_0"
            n_fail = int(rng.integers(5, 10))
            gap = int(rng.integers(3, 24))
            for k in range(n_fail):
                add_ev(window_base + timedelta(seconds=10 + k * gap), ip, u, asset, "failure", sc_id, fam, label)
            if rng.random() < 0.45:
                delay = int(rng.integers(6, 95))
                add_ev(
                    window_base + timedelta(seconds=10 + (n_fail - 1) * gap + delay),
                    ip, u, asset, "success", sc_id, fam, label,
                )
        elif r < 0.52:
            # Benign shared classroom / lab gateway (R2, sometimes R1+R2, overlapping fast logins)
            label = 0
            neg_scenarios.add(sc_id)
            fam = "benign_shared_gateway"
            n_accts = int(rng.integers(5, 9))
            step = int(rng.integers(3, 18))
            for a_idx in range(n_accts):
                u = f"{pool_prefix}_u_{batch_index}_{slot}_{a_idx}"
                reps = int(rng.integers(1, 3)) if a_idx == 0 else 1
                for rep in range(reps):
                    ts = window_base + timedelta(seconds=15 + a_idx * step + rep * int(rng.integers(2, 10)))
                    add_ev(ts, ip, u, asset, "failure", sc_id, fam, label)
                    if rng.random() < 0.50:
                        add_ev(ts + timedelta(seconds=int(rng.integers(5, 40))), ip, u, asset, "success", sc_id, fam, label)
        elif r < 0.76:
            # Suspicious brute-force (overlapping gaps 2-16s and 5-12 failures)
            label = 1
            pos_scenarios.add(sc_id)
            fam = "suspicious_bruteforce"
            u = f"{pool_prefix}_u_{batch_index}_{slot}_0"
            n_fail = int(rng.integers(5, 13))
            gap = int(rng.integers(2, 16))
            for k in range(n_fail):
                add_ev(window_base + timedelta(seconds=5 + k * gap), ip, u, asset, "failure", sc_id, fam, label)
            if rng.random() < 0.65:
                delay = int(rng.integers(2, 35))
                add_ev(
                    window_base + timedelta(seconds=5 + (n_fail - 1) * gap + delay),
                    ip, u, asset, "success", sc_id, fam, label,
                )
        else:
            # Suspicious credential stuffing / spraying (overlapping counts & spacing)
            label = 1
            pos_scenarios.add(sc_id)
            fam = "suspicious_spraying"
            n_accts = int(rng.integers(5, 11))
            step = int(rng.integers(2, 12))
            for a_idx in range(n_accts):
                u = f"{pool_prefix}_u_{batch_index}_{slot}_{a_idx}"
                reps = int(rng.integers(1, 4)) if a_idx == 0 else 1
                for rep in range(reps):
                    ts = window_base + timedelta(seconds=4 + a_idx * step + rep * int(rng.integers(1, 6)))
                    add_ev(ts, ip, u, asset, "failure", sc_id, fam, label)
            if rng.random() < 0.45:
                u0 = f"{pool_prefix}_u_{batch_index}_{slot}_0"
                add_ev(window_base + timedelta(seconds=int(rng.integers(25, 80))), ip, u0, asset, "success", sc_id, fam, label)

    # Add 1 boundary-split positive scenario per batch (to measure fixed-window coverage loss honestly)
    b_sc = f"b{batch_index:02d}-sc-boundary"
    pos_scenarios.add(b_sc)
    b_start = day_start + timedelta(hours=5, minutes=4, seconds=45)
    b_ip = f"10.{batch_index}.9.99"
    b_user = f"{pool_prefix}_u_{batch_index}_bound"
    for k in range(5):
        add_ev(b_start + timedelta(seconds=k * 8), b_ip, b_user, "payroll", "failure", b_sc, "suspicious_boundary_split", 1)

    # Add 1 mixed-label window per 3 batches so mixed-label exclusion logic is exercised
    if batch_index % 3 == 0:
        m_win = day_start + timedelta(hours=6, minutes=0)
        m_ip = f"10.{batch_index}.8.88"
        for k in range(5):
            add_ev(m_win + timedelta(seconds=k * 5), m_ip, f"{pool_prefix}_mix_pos", "portal", "failure", f"b{batch_index:02d}-mix1", "suspicious_bruteforce", 1)
        for k in range(5):
            add_ev(m_win + timedelta(seconds=60 + k * 20), m_ip, f"{pool_prefix}_mix_neg", "portal", "failure", f"b{batch_index:02d}-mix0", "benign_mistyped_or_stale", 0)

    # Add ordinary non-alert background noise
    for n_idx in range(12):
        ts = day_start + timedelta(minutes=int(rng.integers(0, 300)), seconds=int(rng.integers(0, 59)))
        add_ev(
            ts,
            f"10.{batch_index}.20.{n_idx + 1}",
            f"{pool_prefix}_bg_{n_idx}",
            "portal",
            "success" if rng.random() < 0.85 else "failure",
            f"b{batch_index:02d}-bg-{n_idx}",
            "ordinary_login",
            None,
        )

    return SimulatedBatch(
        batch_index=batch_index,
        partition=partition,
        seed=seed,
        events=events,
        positive_scenario_ids=pos_scenarios,
        negative_scenario_ids=neg_scenarios,
    )


def generate_all_batches(num_batches: int = 30) -> list[SimulatedBatch]:
    return [generate_batch(i) for i in range(num_batches)]
