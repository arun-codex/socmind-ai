"""Reproducible offline scikit-learn evaluation & model promotion pipeline."""

from __future__ import annotations

import hashlib
import json
import sys
import time
from datetime import datetime, timezone
from decimal import Decimal, ROUND_HALF_UP
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "apps" / "service"))

from socmind_service.detection import EventInput, detect_and_score_events  # noqa: E402
from socmind_service.ml_runtime import FEATURE_NAMES, FEATURE_VERSION  # noqa: E402
from generate_dataset import BASE_SEED, GENERATOR_VERSION, SimulatedBatch, generate_all_batches  # noqa: E402

REPORTS_DIR = ROOT / "ml" / "reports"
ARTIFACTS_DIR = ROOT / "ml" / "artifacts"
PUBLIC_ML_DIR = ROOT / "apps" / "web" / "public" / "ml"

MIN_PRECISION_AT_10_GAIN = 0.05


def _extract_batch_candidates(batch: SimulatedBatch):
    asset_map = {"payroll": True, "portal": False}
    ev_inputs = [
        EventInput(
            id=e.id,
            event_ref=e.event_ref,
            occurred_at=e.occurred_at,
            source_ip=e.source_ip,
            user_ref=e.user_ref,
            asset_ref=e.asset_ref,
            outcome=e.outcome,
        )
        for e in batch.events
    ]
    ev_lookup = {e.id: e for e in batch.events}
    res = detect_and_score_events(ev_inputs, asset_map, use_ml=False)

    records = []
    mixed_excluded = 0
    matched_pos_scenarios: set[str] = set()

    for alert_idx, cand in enumerate(res.alerts):
        labels_in_window = {
            ev_lookup[eid].label
            for eid in cand.event_ids
            if ev_lookup[eid].label is not None
        }
        sc_ids_in_window = {
            ev_lookup[eid].scenario_id
            for eid in cand.event_ids
            if ev_lookup[eid].label == 1
        }
        matched_pos_scenarios.update(sc_ids_in_window)

        if len(labels_in_window) != 1:
            mixed_excluded += 1
            continue

        label = next(iter(labels_in_window))
        vec = [float(cand.facts.get(name, 0.0)) for name in FEATURE_NAMES]
        records.append(
            {
                "batch_index": batch.batch_index,
                "alert_idx": alert_idx,
                "rule_points": cand.rule_points,
                "window_start": cand.window_start.timestamp(),
                "asset_critical": int(cand.critical_snapshot),
                "label": label,
                "features": vec,
            }
        )
    return records, mixed_excluded, matched_pos_scenarios


def _score_and_rank_batch(records: list[dict], probs: np.ndarray | None) -> list[dict]:
    ranked = []
    for i, r in enumerate(records):
        adj = 0
        prob = None
        if probs is not None:
            prob = float(probs[i])
            dec = Decimal(f"{prob:.6f}")
            adj = int((dec * Decimal("10")).quantize(Decimal("1"), rounding=ROUND_HALF_UP))
        total = min(100, r["rule_points"] + adj)
        ranked.append({**r, "total_score": total, "prob": prob})
    # Tie-break identically to production: higher risk, more recent window, ascending original alert ID
    ranked.sort(key=lambda x: (-x["total_score"], -x["window_start"], x["alert_idx"]))
    return ranked


def _evaluate_partition(
    batches_records: list[list[dict]],
    estimator=None,
    threshold: float | None = None,
) -> tuple[dict, float, dict]:
    all_y: list[int] = []
    all_scores: list[float] = []
    p_at_10_list: list[float] = []
    hi_top10_list: list[int] = []
    fp_top10_list: list[int] = []
    tie_rates: list[float] = []
    total_candidates = 0

    for recs in batches_records:
        if not recs:
            continue
        total_candidates += len(recs)
        X = np.asarray([r["features"] for r in recs], dtype=np.float64)
        probs = estimator.predict_proba(X)[:, 1] if estimator is not None else None
        ranked = _score_and_rank_batch(recs, probs)

        top10 = ranked[:10]
        p10 = sum(r["label"] for r in top10) / 10.0
        hi10 = sum(1 for r in top10 if r["label"] == 1 and r["asset_critical"] == 1)
        fp10 = sum(1 for r in top10 if r["label"] == 0)

        p_at_10_list.append(p10)
        hi_top10_list.append(hi10)
        fp_top10_list.append(fp10)

        scores_in_batch = [r["total_score"] for r in ranked]
        unique_scores = len(set(scores_in_batch))
        tie_rate = 1.0 - (unique_scores / len(scores_in_batch)) if len(scores_in_batch) > 1 else 0.0
        tie_rates.append(tie_rate)

        for r in recs:
            all_y.append(r["label"])
        if probs is not None:
            all_scores.extend([float(p) for p in probs])
        else:
            all_scores.extend([r["rule_points"] / 100.0 for r in recs])

    y_arr = np.asarray(all_y)
    s_arr = np.asarray(all_scores)
    ap = float(average_precision_score(y_arr, s_arr))

    # Select threshold on validation if not provided
    chosen_th = threshold
    if chosen_th is None:
        best_f1 = -1.0
        chosen_th = 0.5
        for cand_th in np.linspace(0.2, 0.85, 27):
            preds = (s_arr >= cand_th).astype(int)
            f1_val = float(f1_score(y_arr, preds, zero_division=0))
            if f1_val > best_f1:
                best_f1 = f1_val
                chosen_th = float(cand_th)

    y_pred = (s_arr >= chosen_th).astype(int)
    cm = confusion_matrix(y_arr, y_pred).tolist()
    metrics = {
        "mean_precision_at_10": round(float(np.mean(p_at_10_list)), 6),
        "per_batch_p10": [round(x, 4) for x in p_at_10_list],
        "mean_high_impact_top_10": round(float(np.mean(hi_top10_list)), 4),
        "mean_fp_top_10": round(float(np.mean(fp_top10_list)), 4),
        "average_precision": round(ap, 6),
        "precision": round(float(precision_score(y_arr, y_pred, zero_division=0)), 6),
        "recall": round(float(recall_score(y_arr, y_pred, zero_division=0)), 6),
        "f1": round(float(f1_score(y_arr, y_pred, zero_division=0)), 6),
        "threshold": round(chosen_th, 4),
        "confusion_matrix": cm,
        "tie_rate": round(float(np.mean(tie_rates)), 4),
        "candidate_count": total_candidates,
    }
    return metrics, chosen_th, {"p10_list": p_at_10_list}


def main() -> None:
    t_start = time.perf_counter()
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    PUBLIC_ML_DIR.mkdir(parents=True, exist_ok=True)

    batches = generate_all_batches(30)
    by_part: dict[str, list[list[dict]]] = {"train": [], "val": [], "test": []}
    total_mixed = 0
    total_pos_scenarios = 0
    matched_pos_scenarios = 0
    total_candidates = 0

    for b in batches:
        recs, mixed, matched_pos = _extract_batch_candidates(b)
        total_mixed += mixed
        total_pos_scenarios += len(b.positive_scenario_ids)
        matched_pos_scenarios += len(matched_pos)
        total_candidates += len(recs)
        by_part[b.partition].append(recs)

    train_recs = [r for batch_recs in by_part["train"] for r in batch_recs]
    X_train = np.asarray([r["features"] for r in train_recs], dtype=np.float64)
    y_train = np.asarray([r["label"] for r in train_recs], dtype=np.int64)

    # Model 1: Logistic Regression (training-only imputation and scaling)
    logreg = Pipeline(
        [
            ("imputer", SimpleImputer(strategy="median")),
            ("scaler", StandardScaler()),
            ("clf", LogisticRegression(max_iter=1000, random_state=BASE_SEED)),
        ]
    )
    logreg.fit(X_train, y_train)

    # Model 2: Random Forest (tune depth on validation only)
    best_rf = None
    best_rf_p10 = -1.0
    best_rf_depth = 6
    for depth in [4, 6, 8]:
        rf = Pipeline(
            [
                ("imputer", SimpleImputer(strategy="median")),
                (
                    "clf",
                    RandomForestClassifier(
                        n_estimators=100,
                        max_depth=depth,
                        min_samples_leaf=3,
                        random_state=BASE_SEED,
                    ),
                ),
            ]
        )
        rf.fit(X_train, y_train)
        m_val, _, _ = _evaluate_partition(by_part["val"], rf)
        if m_val["mean_precision_at_10"] > best_rf_p10:
            best_rf_p10 = m_val["mean_precision_at_10"]
            best_rf = rf
            best_rf_depth = depth

    # Evaluate all three queues on validation
    rules_val, rules_th, _ = _evaluate_partition(by_part["val"], None)
    logreg_val, logreg_th, _ = _evaluate_partition(by_part["val"], logreg)
    rf_val, rf_th, _ = _evaluate_partition(by_part["val"], best_rf)

    candidates = [
        ("logistic_regression", logreg, logreg_val, logreg_th),
        ("random_forest", best_rf, rf_val, rf_th),
    ]
    candidates.sort(key=lambda item: (item[2]["mean_precision_at_10"], item[2]["average_precision"]), reverse=True)
    best_name, best_est, best_val_metrics, best_th = candidates[0]

    val_gain = round(best_val_metrics["mean_precision_at_10"] - rules_val["mean_precision_at_10"], 6)
    hi_preserved = best_val_metrics["mean_high_impact_top_10"] >= rules_val["mean_high_impact_top_10"]
    promoted = val_gain >= MIN_PRECISION_AT_10_GAIN and hi_preserved

    # Clean stale artifacts before writing
    for old_art in ARTIFACTS_DIR.glob("*.joblib"):
        old_art.unlink()

    if promoted:
        promo_reason = (
            f"{best_name} improved validation Precision@10 by +{val_gain:.4f} (>= +{MIN_PRECISION_AT_10_GAIN:.2f}) "
            f"and preserved critical-asset top-10 count ({best_val_metrics['mean_high_impact_top_10']:.2f} vs "
            f"{rules_val['mean_high_impact_top_10']:.2f})."
        )
    else:
        promo_reason = (
            f"Best candidate ({best_name}) achieved {val_gain:+.4f} Precision@10 gain; "
            f"promotion gate (>= +{MIN_PRECISION_AT_10_GAIN:.2f} without high-impact drop) not met."
        )

    # Run held-out test set evaluation ONCE
    rules_test, _, _ = _evaluate_partition(by_part["test"], None, threshold=rules_th)
    logreg_test, _, _ = _evaluate_partition(by_part["test"], logreg, threshold=logreg_th)
    rf_test, _, _ = _evaluate_partition(by_part["test"], best_rf, threshold=rf_th)
    selected_test = rf_test if best_name == "random_forest" else logreg_test

    artifact_info = None
    if promoted:
        model_version = f"socmind-{best_name}-v1"
        artifact_path = ARTIFACTS_DIR / f"{model_version}.joblib"
        bundle = {
            "model_version": model_version,
            "feature_version": FEATURE_VERSION,
            "feature_names": FEATURE_NAMES,
            "estimator": best_est,
            "validation_metrics": best_val_metrics,
            "test_metrics": selected_test,
        }
        joblib.dump(bundle, artifact_path)
        sha256 = hashlib.sha256(artifact_path.read_bytes()).hexdigest()
        artifact_info = {
            "model_version": model_version,
            "path": artifact_path.relative_to(ROOT).as_posix(),
            "sha256": sha256,
        }

    coverage = matched_pos_scenarios / total_pos_scenarios if total_pos_scenarios else 0.0
    elapsed = round(time.perf_counter() - t_start, 3)

    summary = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "generator_version": GENERATOR_VERSION,
        "feature_version": FEATURE_VERSION,
        "feature_names": FEATURE_NAMES,
        "elapsed_seconds": elapsed,
        "dataset_manifest": {
            "seed": BASE_SEED,
            "total_batches": len(batches),
            "train_batches": len(by_part["train"]),
            "validation_batches": len(by_part["val"]),
            "test_batches": len(by_part["test"]),
            "excluded_mixed_label_windows": total_mixed,
            "total_candidate_alerts": total_candidates,
            "positive_scenarios_total": total_pos_scenarios,
            "positive_scenarios_covered": matched_pos_scenarios,
            "detection_coverage": round(coverage, 4),
        },
        "validation_comparison": {
            "rules_only": rules_val,
            "logistic_regression": logreg_val,
            "random_forest": rf_val,
            "rf_selected_max_depth": best_rf_depth,
        },
        "promotion_decision": {
            "selected_model": best_name if promoted else None,
            "best_candidate": best_name,
            "promoted": promoted,
            "min_precision_at_10_gain": MIN_PRECISION_AT_10_GAIN,
            "validation_gain": round(val_gain, 6),
            "reason": promo_reason,
            "artifact": artifact_info,
        },
        "held_out_test": {
            "rules_only": rules_test,
            "logistic_regression": logreg_test,
            "random_forest": rf_test,
            "selected_hybrid": selected_test,
        },
    }

    (REPORTS_DIR / "evaluation_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    (PUBLIC_ML_DIR / "evaluation_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")

    # Generate Model Card Markdown
    card = f"""# SOCMind AI — Model Card & Evaluation Report

- **Generated:** {summary['generated_at']}
- **Generator:** `{GENERATOR_VERSION}` (seed `{BASE_SEED}`)
- **Feature schema:** `{FEATURE_VERSION}` ({len(FEATURE_NAMES)} window features; zero IDs, IPs, notes, or rule scores)
- **Partitions:** 18 train / 6 validation / 6 held-out test batches (disjoint account pools)
- **Excluded mixed-label windows:** {total_mixed}
- **Detection coverage:** {matched_pos_scenarios} / {total_pos_scenarios} positive scenarios ({coverage:.2%}; fixed 5-minute windows miss boundary-split episodes)

## Validation Queue Comparison (6 unseen batches)

| Queue | Mean P@10 | High-Impact Top-10 | Average Precision | F1 | Tie Rate |
| --- | ---: | ---: | ---: | ---: | ---: |
| Rules-only baseline | {rules_val['mean_precision_at_10']:.4f} | {rules_val['mean_high_impact_top_10']:.2f} | {rules_val['average_precision']:.4f} | {rules_val['f1']:.4f} | {rules_val['tie_rate']:.2%} |
| Hybrid + Logistic Regression | {logreg_val['mean_precision_at_10']:.4f} | {logreg_val['mean_high_impact_top_10']:.2f} | {logreg_val['average_precision']:.4f} | {logreg_val['f1']:.4f} | {logreg_val['tie_rate']:.2%} |
| Hybrid + Random Forest (depth={best_rf_depth}) | {rf_val['mean_precision_at_10']:.4f} | {rf_val['mean_high_impact_top_10']:.2f} | {rf_val['average_precision']:.4f} | {rf_val['f1']:.4f} | {rf_val['tie_rate']:.2%} |

## Promotion Gate Decision

- **Promoted:** `{promoted}`
- **Decision:** {promo_reason}
"""
    if artifact_info:
        card += f"- **Artifact:** `{artifact_info['path']}` (`sha256: {artifact_info['sha256']}`)\n"

    card += f"""
## Held-Out Test Set Results (6 locked batches)

| Queue | Mean P@10 | High-Impact Top-10 | Average Precision | F1 |
| --- | ---: | ---: | ---: | ---: |
| Rules-only baseline | {rules_test['mean_precision_at_10']:.4f} | {rules_test['mean_high_impact_top_10']:.2f} | {rules_test['average_precision']:.4f} | {rules_test['f1']:.4f} |
| {best_name} | {selected_test['mean_precision_at_10']:.4f} | {selected_test['mean_high_impact_top_10']:.2f} | {selected_test['average_precision']:.4f} | {selected_test['f1']:.4f} |
"""
    (REPORTS_DIR / "MODEL_CARD.md").write_text(card, encoding="utf-8")
    print(f"Experiment completed in {elapsed}s. Promoted={promoted}. Summary written to ml/reports/evaluation_summary.json")


if __name__ == "__main__":
    main()
