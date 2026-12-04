# Phase 4 — Risk Scoring Report

**Input dataset:** `data/processed/features_engineered.parquet`  
**Rows scored:** 10,000  
**Output dataset:** `data/processed/scored_dataset.parquet`

---

## 1. Risk Score Distribution Statistics

| Label | Mean | Median | Std |
|---|---|---|---|
| BENIGN | 59.89 | 47.00 | 25.42 |
| PortScan | 99.77 | 100.00 | 3.35 |

---

## 2. Risk Level Breakdown

| Risk Level | BENIGN count | BENIGN % | PortScan count | PortScan % | Total |
|---|---|---|---|---|---|
| Low | 375 | 7.5% | 4 | 0.1% | 379 |
| Medium | 2,207 | 44.1% | 2 | 0.0% | 2,209 |
| High | 536 | 10.7% | 14 | 0.3% | 550 |
| Critical | 1,882 | 37.6% | 4,980 | 99.6% | 6,862 |

---

## 3. Validation — Cross-tabulation Risk Level vs True Label

| Risk Level | BENIGN | PortScan |
|---|---|---|
| Low | 375 | 4 |
| Medium | 2207 | 2 |
| High | 536 | 14 |
| Critical | 1882 | 4980 |

**99.9% of PortScan flows score High or Critical** (4,994 of 5,000).

---

## 4. Top 10 Highest-Risk Destination Ports (PortScan Flows)

| Rank | Destination Port | Mean Risk Score | Flow Count |
|---|---|---|---|
| 1 | 65389 | 100.00 | 4 |
| 2 | 55555 | 100.00 | 3 |
| 3 | 55056 | 100.00 | 1 |
| 4 | 55055 | 100.00 | 2 |
| 5 | 54328 | 100.00 | 3 |
| 6 | 54045 | 100.00 | 5 |
| 7 | 52869 | 100.00 | 3 |
| 8 | 52848 | 100.00 | 5 |
| 9 | 52822 | 100.00 | 2 |
| 10 | 52673 | 100.00 | 4 |

---

## 5. Output Files

| File | Description |
|---|---|
| `data/processed/scored_dataset.parquet` | Full dataset with Risk_Score and Risk_Level |
| `reports/figures/risk_score_distribution.png` | Histogram overlay BENIGN vs PortScan |
| `reports/figures/risk_level_breakdown_pie.png` | Pie chart of Risk_Level distribution |
| `reports/figures/top20_high_risk_ports.png` | Top 20 dest ports by mean risk score |
| `reports/figures/risk_score_vs_features.png` | 1×5 scatter: Risk Score vs rule features |
| `reports/phase4_risk_scoring_rules.md` | Rule documentation |
| `reports/phase4_risk_scoring_report.md` | This report |
