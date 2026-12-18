# SOCMind AI — Model Card & Evaluation Report

- **Generated:** 2026-12-18T12:04:05.512658+00:00
- **Generator:** `sim-v1.0` (seed `20261218`)
- **Feature schema:** `v1` (13 window features; zero IDs, IPs, notes, or rule scores)
- **Partitions:** 18 train / 6 validation / 6 held-out test batches (disjoint account pools)
- **Excluded mixed-label windows:** 10
- **Detection coverage:** 360 / 380 positive scenarios (94.74%; fixed 5-minute windows miss boundary-split episodes)

## Validation Queue Comparison (6 unseen batches)

| Queue | Mean P@10 | High-Impact Top-10 | Average Precision | F1 | Tie Rate |
| --- | ---: | ---: | ---: | ---: | ---: |
| Rules-only baseline | 0.4333 | 2.83 | 0.4541 | 0.5957 | 69.44% |
| Hybrid + Logistic Regression | 0.4833 | 3.17 | 0.9522 | 0.8800 | 34.03% |
| Hybrid + Random Forest (depth=4) | 0.4833 | 3.17 | 0.9631 | 0.8966 | 34.72% |

## Promotion Gate Decision

- **Promoted:** `True`
- **Decision:** random_forest improved validation Precision@10 by +0.0500 (>= +0.05) and preserved critical-asset top-10 count (3.17 vs 2.83).
- **Artifact:** `ml\artifacts\socmind-random_forest-v1.joblib` (`sha256: e0a16b6fea27d16b49274fb4b04e28d8f63796b6823d3d8a5509dbac9e721449`)

## Held-Out Test Set Results (6 locked batches)

| Queue | Mean P@10 | High-Impact Top-10 | Average Precision | F1 |
| --- | ---: | ---: | ---: | ---: |
| Rules-only baseline | 0.5333 | 3.50 | 0.5403 | 0.6700 |
| random_forest | 0.6500 | 4.00 | 0.9564 | 0.8613 |
