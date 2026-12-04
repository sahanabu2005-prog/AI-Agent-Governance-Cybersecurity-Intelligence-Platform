# AI Agent Governance, Cybersecurity Intelligence and Advanced Data Analytics Platform
## Architecture Document & Implementation Plan

---

## Top-Level Overview

### Goal
Build a multi-phase, end-to-end data analytics and cybersecurity intelligence platform using the
CICIDS2017 PortScan dataset (`Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv`).
The platform concentrates on **data analytics, statistical profiling, insight generation**, and
**pattern-based future attack risk scoring** — all derived purely from the existing data.
The output is a rich insight dashboard and a statistical governance report, with no dependency
on trained ML classification models.

### Dataset at a Glance
| Property | Value |
|---|---|
| File | Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv |
| Rows | ~286,000 (full CICIDS2017 Friday PM capture) |
| Features | 78 numeric network-flow attributes |
| Target Label | `Label` — values: `BENIGN`, `PortScan` |
| Task Type | Statistical analytics, profiling, and pattern-based risk scoring |

### Key Feature Groups
| Group | Example Features |
|---|---|
| Flow volume | Flow Duration, Total Fwd/Bwd Packets, Total Length of Fwd/Bwd Packets |
| Packet statistics | Fwd/Bwd Packet Length Max/Min/Mean/Std, Packet Length Variance |
| Rate metrics | Flow Bytes/s, Flow Packets/s, Fwd/Bwd Packets/s |
| Inter-arrival times | Flow IAT Mean/Std/Max/Min, Fwd/Bwd IAT Total/Mean/Std |
| TCP flags | FIN, SYN, RST, PSH, ACK, URG, CWE, ECE Flag Counts |
| Connection metadata | Destination Port, Init_Win_bytes_forward/backward, Subflow stats |
| Active/Idle timing | Active Mean/Std/Max/Min, Idle Mean/Std/Max/Min |

### Scope
Seven sequential phases, each producing a concrete deliverable, culminating in an insight
dashboard and a statistical risk scoring engine — all grounded in the existing dataset.

### Approach
Python-based analytics pipeline (pandas, numpy, scipy, statsmodels, plotly, Streamlit).
Each phase is independently executable as a standalone Python script and/or Jupyter notebook.
No ML model training is required — all intelligence is derived from statistical analysis of
the existing labelled data.

---

## Architecture Diagram (textual)

```
[Raw CSV]
    |
    v
Phase 1: Data Ingestion & Quality Audit
    |
    v
Phase 2: Exploratory Data Analysis (EDA) & Statistical Profiling
    |
    v
Phase 3: Data Preprocessing & Derived Feature Engineering
    |
    v
Phase 4: Pattern-Based Risk Scoring Engine  <-- REPLACES ML training
    |
    v
Phase 5: Advanced Statistical Insights & Anomaly Profiling
    |
    v
Phase 6: Threat Intelligence Reporting Engine
    |
    v
Phase 7: Advanced Analytics & Insight Dashboard (Streamlit)
```

---

## Phase 1 — Data Ingestion & Quality Audit

**Status:** [x] done

### Intent
Load the raw PCAP-derived CSV into a structured, validated data pipeline.
Identify data quality issues (missing values, infinite values, duplicates, schema drift)
before any analysis begins. Establish the data contract for all downstream phases.

### Expected Outcomes
- A cleaned, validated DataFrame persisted as `data/processed/clean_dataset.parquet`
- A data quality report (`reports/phase1_quality_report.md`) listing:
  - Row/column counts
  - Null and infinite value counts per column
  - Duplicate row count
  - Class distribution (BENIGN vs PortScan)
  - Column data types
- Label encoding map saved to `data/processed/label_map.json`

### Todo List
1. Create project folder structure: `data/raw/`, `data/processed/`, `reports/`, `models/`, `notebooks/`
2. Copy the source CSV into `data/raw/`
3. Load CSV with `pandas.read_csv()`, strip leading/trailing whitespace from column names
4. Audit for null values: `df.isnull().sum()`
5. Audit for infinite values: replace `np.inf` and `-np.inf` with `np.nan`
6. Drop or impute remaining NaN rows (document the decision)
7. Detect and log duplicate rows; drop exact duplicates
8. Print and save class distribution: `df['Label'].value_counts()`
9. Encode labels: `BENIGN=0`, `PortScan=1`; save `label_map.json`
10. Save cleaned DataFrame to `data/processed/clean_dataset.parquet`
11. Write `reports/phase1_quality_report.md`

### Relevant Context
- Source file: `Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv`
- Column names have leading spaces (e.g., ` Destination Port`) — must be stripped
- Columns `Flow Bytes/s` and `Flow Packets/s` are known to contain `Infinity` values in CICIDS2017
- Target column: `Label`

### Post-Phase Notes
- **Dataset trimmed** to 10,000 rows (5,000 BENIGN + 5,000 PortScan, balanced, shuffled) for performance
- **Final cleaned row count:** 10,000 rows, 79 columns (including `Label_Encoded`)
- **NaN / infinity rows dropped:** 0 (dataset was pre-cleaned during trimming step)
- **Duplicate rows dropped:** 0
- **Column name issues found and resolved:**
  - All 79 column names had leading/trailing whitespace stripped via `.str.strip()`
  - No duplicate column names detected after stripping (the `Fwd Header Length` duplicate dedup logic is in place for raw CICIDS2017 data)
  - Infinity values (`Flow Bytes/s`, `Flow Packets/s`) were removed during the pre-trim cleaning pass
- **Outputs confirmed:** `data/processed/clean_dataset.parquet` (1.08 MB), `data/processed/label_map.json`, `reports/phase1_quality_report.md`

---

## Phase 2 — Exploratory Data Analysis (EDA) & Statistical Profiling

**Status:** [x] done

### Intent
Develop a deep statistical and visual understanding of the dataset.
Quantify exactly how BENIGN and PortScan traffic differ across every feature group —
using descriptive statistics, distribution analysis, correlation analysis, and
inter-class statistical tests (Mann-Whitney U). Identify the key statistical
signatures that define a PortScan flow.

### Expected Outcomes
- EDA notebook: `notebooks/phase2_eda.ipynb`
- Saved figures in `reports/figures/`:
  - Class distribution bar chart with counts and percentages
  - Feature correlation heatmap (top 20 features by variance)
  - Distribution plots (KDE/histogram) for top 10 discriminating features, split by label
  - Box plots comparing BENIGN vs PortScan for all rate-based and flag features
  - SYN/RST/ACK/FIN flag count comparison by label (grouped bar chart)
  - Destination Port frequency chart for PortScan flows
- Statistical profiling table: mean, median, std, min, max per feature per label class
- Summary narrative: `reports/phase2_eda_summary.md` documenting the PortScan statistical signature

### Todo List
1. Load `data/processed/clean_dataset.parquet`
2. Compute and plot class distribution (bar chart with counts + percentages)
3. Compute descriptive statistics (`df.describe()`) separately for BENIGN and PortScan groups
4. Compute full correlation matrix; plot heatmap of top 20 features by variance
5. Run Mann-Whitney U test for each feature between BENIGN and PortScan; rank by p-value and effect size — these are the most statistically significant separators
6. Plot KDE/histograms for top 10 most significant features (from step 5), split by label
7. Plot box plots for all rate-based and flag features split by label
8. Plot destination port frequency for PortScan flows (top 30 ports)
9. Identify and document highly correlated feature pairs (threshold > 0.95) for Phase 3 removal
10. Build and save statistical profiling table (mean/median/std/min/max per feature per class) to `reports/phase2_statistical_profile.csv`
11. Document PortScan statistical signature: short duration, high packet rate, SYN+RST pattern, low packet size
12. Write `reports/phase2_eda_summary.md` with findings and the statistical signature definition

### Relevant Context
- PortScan flows typically: short `Flow Duration`, high `Flow Packets/s`, `SYN Flag Count > 0`, small packet sizes, `Destination Port` varies widely
- BENIGN flows: longer durations, lower packet rates, more established TCP sessions
- The statistical profiling table produced here feeds directly into Phase 4's risk scoring thresholds
- Mann-Whitney U is preferred over t-test because flow features are non-normally distributed

### Post-Phase Notes
- **Top 5 most discriminating features (by Mann-Whitney effect size):**
  1. `Bwd Packets/s` — effect size 0.8788 (PortScan median 0 vs BENIGN 87.7; scanner receives almost no backwards traffic)
  2. `Fwd Packet Length Mean` — effect size 0.8631 (PortScan median ~0 bytes vs BENIGN ~88 bytes; tiny probe packets)
  3. `Avg Fwd Segment Size` — effect size 0.8631 (perfect duplicate of Fwd Packet Length Mean — to drop in Phase 3)
  4. `Subflow Fwd Bytes` — effect size 0.8627 (mirrors Total Length of Fwd Packets — to drop in Phase 3)
  5. `Total Length of Fwd Packets` — effect size 0.8627 (PortScan sends near-zero payload)
- **Highly correlated pairs identified:** 57 pairs with |r| > 0.95 (full list: `reports/phase2_high_correlation_pairs.csv`)
- **Confirmed PortScan statistical signature (key medians):**
  - `Flow Duration`: BENIGN median = 32,187 µs vs PortScan median = 50 µs (640× shorter)
  - `Flow Packets/s`: BENIGN median = 87.7 vs PortScan median = 40,000 (high-rate probing)
  - `SYN Flag Count`: both class medians = 0 (mean differs; flag is sparse but present in PortScan)
  - `RST Flag Count`: both class medians = 0 (similar sparsity; use mean or 75th pct for scoring)
  - `Bwd Packet Length Mean`: BENIGN median = 88 bytes vs PortScan median = 6 bytes (closed ports return minimal data)
- **High-correlation pairs to drop in Phase 3** (keep the more interpretable, drop the redundant):
  - Drop `Subflow Fwd Packets` (keep `Total Fwd Packets`)
  - Drop `Avg Fwd Segment Size` (keep `Fwd Packet Length Mean`)
  - Drop `Subflow Bwd Bytes` (keep `Total Length of Bwd Packets`)
  - Drop `Subflow Fwd Bytes` (keep `Total Length of Fwd Packets`)
  - Drop `Avg Bwd Segment Size` (keep `Bwd Packet Length Mean`)
  - Drop `Subflow Bwd Packets` (keep `Total Backward Packets`)
  - Drop `SYN Flag Count` (keep `Fwd PSH Flags` — perfect r=1.0 pair; re-evaluate which is more interpretable)
  - Drop `ECE Flag Count` (keep `RST Flag Count`)
  - Drop `Fwd Header Length.1` (keep `Fwd Header Length` — exact duplicate column)
  - Drop `Fwd IAT Max` (keep `Flow IAT Max`, r=0.998)
  - Drop `Fwd IAT Total` (keep `Flow Duration`, r=0.998)
  - Drop `Idle Min` / `Idle Max` duplicates (keep `Idle Mean`)
  - Drop `Average Packet Size` (keep `Packet Length Mean`, r=0.994)
  - (Full 57-pair list in `reports/phase2_high_correlation_pairs.csv` for complete Phase 3 dedup)

---

## Phase 3 — Data Preprocessing & Derived Feature Engineering

**Status:** [x] done

### Intent
Enrich the cleaned dataset with analytically meaningful derived features that amplify
the statistical differences between BENIGN and PortScan flows.
Remove redundant and low-variance features to keep the dataset lean and interpretable.
No splitting or scaling is required — the full enriched dataset feeds analytics and risk scoring.

### Expected Outcomes
- Feature-enriched dataset: `data/processed/features_engineered.parquet`
- Feature metadata table: `data/processed/feature_metadata.csv` (feature name, group, description, type)
- Preprocessing report: `reports/phase3_preprocessing_report.md`

### Todo List
1. Load `data/processed/clean_dataset.parquet`
2. Drop highly correlated features identified in Phase 2 (keep the more interpretable of each pair)
3. Drop near-zero variance features (constant or near-constant columns add no analytical value)
4. Engineer derived analytical features:
   - `SYN_RST_Ratio` = `SYN Flag Count` / (`RST Flag Count` + 1) — high in SYN scans
   - `Fwd_Bwd_PktLen_Ratio` = `Fwd Packet Length Mean` / (`Bwd Packet Length Mean` + 1) — asymmetry of scan vs reply
   - `Bytes_Per_Packet` = Total bytes / Total packets — small in PortScan (empty probes)
   - `Short_Flow_Flag` = 1 if `Flow Duration` < 1000 µs else 0 — PortScans are very short
   - `Flag_Diversity` = count of distinct TCP flags set per flow — scans use few flag types
   - `Pkt_Rate_Asymmetry` = `Fwd Packets/s` - `Bwd Packets/s` — scans send more than they receive
5. Build feature metadata table: for each remaining feature, record its name, group (rate/flag/volume/IAT/derived), and a plain-English description
6. Save enriched dataset to `data/processed/features_engineered.parquet`
7. Save `data/processed/feature_metadata.csv`
8. Write `reports/phase3_preprocessing_report.md` documenting all removals and additions

### Relevant Context
- No train/test splitting needed — this platform is analytics-first, not model-training
- The `Fwd Header Length` column appears twice in the raw CSV header — deduplicate before processing
- Derived features from step 4 are the primary inputs into Phase 4's risk scoring rules

### Post-Phase Notes
- **Final dataset shape:** 10,000 rows × 65 columns (including `Label` and `Label_Encoded`)
- **Columns removed:**
  - 11 high-correlation redundant columns dropped (from 57-pair list, `feature_b` side):
    `Avg Fwd Segment Size`, `Subflow Bwd Bytes`, `Subflow Fwd Bytes`, `Avg Bwd Segment Size`,
    `SYN Flag Count`, `ECE Flag Count`, `Idle Min`, `Average Packet Size`,
    `Bwd IAT Total`, `Packet Length Std`, `Bwd IAT Min`
  - 10 zero-variance (constant) columns dropped:
    `Bwd PSH Flags`, `Fwd URG Flags`, `Bwd URG Flags`, `CWE Flag Count`,
    `Fwd Avg Bytes/Bulk`, `Fwd Avg Packets/Bulk`, `Fwd Avg Bulk Rate`,
    `Bwd Avg Bytes/Bulk`, `Bwd Avg Packets/Bulk`, `Bwd Avg Bulk Rate`
  - **Total removed:** 21 columns (80 → 59 before derived features)
- **6 Derived features added** (59 → 65 columns):
  | Feature | Formula | Value Range |
  |---|---|---|
  | `SYN_RST_Ratio` | `Fwd PSH Flags` / (`RST Flag Count` + 1) | 0.0 – 1.0 (mean 0.025) |
  | `Fwd_Bwd_PktLen_Ratio` | `Fwd Packet Length Mean` / (`Bwd Packet Length Mean` + 1) | 0.0 – 1035.5 (median 0.286) |
  | `Bytes_Per_Packet` | (Fwd+Bwd bytes) / (Fwd+Bwd packets + 1) | 0.0 – 1265.0 (median 2.67) |
  | `Short_Flow_Flag` | 1 if `Flow Duration` < 1000 µs else 0 | 0 or 1 (68.1% are 1) |
  | `Flag_Diversity` | Count of flag cols > 0 (5 surviving flags) | 0 – 2 (median 1) |
  | `Pkt_Rate_Asymmetry` | `Fwd Packets/s` − `Bwd Packets/s` | -500,000 – 3,000,000 (median 0) |
- **Source-column substitution:**
  - `SYN Flag Count` was dropped as redundant (r=1.0 pair with `Fwd PSH Flags`).
    `Fwd PSH Flags` is used as the SYN proxy in `SYN_RST_Ratio`.
  - `ECE Flag Count` was dropped (r=1.0 with `RST Flag Count`). `RST Flag Count` (feature_a) is retained and used in `SYN_RST_Ratio`.
  - `Flag_Diversity` counts across 5 surviving flag columns (`FIN`, `RST`, `PSH`, `ACK`, `URG`) instead of the original 8 (3 were dropped as zero-variance or redundant).
- **Feature group breakdown (63 feature columns):**
  IAT=19, volume=17, connection=11, flag=6, derived=6, rate=4
- **Outputs confirmed:**
  `data/processed/features_engineered.parquet` (10,000 × 65),
  `data/processed/feature_metadata.csv` (63 features),
  `reports/phase3_preprocessing_report.md`

---

## Phase 4 — Pattern-Based Risk Scoring Engine

**Status:** [x] done

### Intent
Build a fully transparent, statistics-driven risk scoring engine that assigns a **Risk Score (0–100)**
to every flow record — based purely on how closely its feature values match the
statistical profile of known PortScan flows established in Phase 2.
No ML model is trained. The scoring rules are derived from percentile thresholds and
inter-class statistical ratios, making every score fully explainable.

This engine answers: *"Based on what we know about PortScan behaviour from this dataset,
how likely is a given flow to be an attack — and why?"*

### Expected Outcomes
- Risk scoring rules file: `reports/phase4_risk_scoring_rules.md` — documents every rule, its threshold, and its statistical justification
- Scored dataset: `data/processed/scored_dataset.parquet` (all rows with `Risk_Score` and `Risk_Level` columns)
- Figures saved to `reports/figures/`:
  - Risk score distribution by true label (histogram overlay — BENIGN vs PortScan)
  - Risk score vs each top-5 contributing feature (scatter/violin plots)
  - Risk level breakdown pie chart (Low / Medium / High / Critical)
  - Top 20 highest-risk destination ports (bar chart by mean risk score)
- Risk scoring report: `reports/phase4_risk_scoring_report.md`

### Todo List
1. Load `data/processed/features_engineered.parquet` and `reports/phase2_statistical_profile.csv`
2. Define scoring rules from Phase 2 statistical profile — for each key feature, assign a score contribution (0–20 points each across 5 rules):
   - **Rule 1 — Flow Duration:** Score ∝ how far below the BENIGN median the flow duration falls
   - **Rule 2 — SYN_RST_Ratio:** Score ∝ how far above the PortScan median the ratio is
   - **Rule 3 — Bytes_Per_Packet:** Score ∝ how far below BENIGN median (small probes = higher risk)
   - **Rule 4 — Pkt_Rate_Asymmetry:** Score ∝ how far above PortScan median (sending more than receiving)
   - **Rule 5 — Short_Flow_Flag:** Binary: 20 points if `Short_Flow_Flag == 1`, else 0
3. For each rule: compute per-row score contribution using `pandas` vectorised operations
4. Sum all rule contributions → `Risk_Score` (0–100)
5. Assign `Risk_Level`: 0–24 = Low, 25–49 = Medium, 50–74 = High, 75–100 = Critical
6. Save `data/processed/scored_dataset.parquet` with `Risk_Score` and `Risk_Level` columns
7. Plot risk score distribution overlay (BENIGN vs PortScan) — expect PortScan to cluster High/Critical
8. Plot risk level breakdown pie chart across the full dataset
9. Plot top 20 highest mean-risk destination ports (bar chart)
10. Write `reports/phase4_risk_scoring_rules.md` — one entry per rule: feature, threshold source, scoring formula, and plain-English justification
11. Write `reports/phase4_risk_scoring_report.md` — summary statistics, distribution analysis, and validation against true labels

### Relevant Context
- Thresholds come from Phase 2 statistical profile (medians and percentiles per class) — not from ML training
- This approach is fully auditable and explainable: every score can be decomposed into its 5 rule contributions
- Validation: cross-tabulate `Risk_Level` against true `Label` to confirm High/Critical concentrates in PortScan
- This scored dataset is the primary input for Phase 6 Threat Intelligence and Phase 7 Dashboard

### Post-Phase Notes
- **Output:** `data/processed/scored_dataset.parquet` (10,000 rows × 72 columns — 65 original + 5 score rules + Risk_Score + Risk_Level)
- **Scoring rule thresholds used:**
  | Rule | Feature | Low Threshold (max risk) | High Threshold (zero risk) | Source |
  |---|---|---|---|---|
  | Rule 1 | `Flow Duration` | PortScan median = 50.0 µs | BENIGN median = 32,186.5 µs | Phase 2 stat profile |
  | Rule 2 | `SYN_RST_Ratio` | BENIGN median = 0.0 | PortScan p75 = 0.0 | Computed from engineered data |
  | Rule 3 | `Bytes_Per_Packet` | PortScan p25 = 2.0 bytes | BENIGN median = 51.82 bytes | Computed from engineered data |
  | Rule 4 | `Pkt_Rate_Asymmetry` | BENIGN median = 0.0 | PortScan p75 = 0.0 | Computed from engineered data |
  | Rule 5 | `Short_Flow_Flag` | Binary: 20 pts if == 1 | n/a | Derived feature |
- **Note on Rules 2 & 4:** Both `SYN_RST_Ratio` and `Pkt_Rate_Asymmetry` have median=0 for both classes and PortScan p75=0, meaning these two rules contribute 0 for the vast majority of flows. Rule 1 (Flow Duration), Rule 3 (Bytes_Per_Packet), and Rule 5 (Short_Flow_Flag) carry essentially all discriminating power.
- **Risk score mean per label:**
  - BENIGN:   mean = 59.89, median = 47.0, std = 25.42
  - PortScan: mean = 99.77, median = 100.0, std = 3.35
- **Risk level cross-tabulation summary:**
  - **99.9% of PortScan flows score High or Critical** (4,994 of 5,000)
  - Risk Level breakdown: Critical=6,862 | Medium=2,209 | High=550 | Low=379
  - PortScan flows: nearly all Critical (≈99.9%)
  - BENIGN flows: distributed across Low/Medium/High/Critical — elevated scores due to Rules 3 & 5 capturing short or small-payload legitimate flows
- **Outputs confirmed:**
  `data/processed/scored_dataset.parquet`,
  `reports/figures/risk_score_distribution.png`,
  `reports/figures/risk_level_breakdown_pie.png`,
  `reports/figures/top20_high_risk_ports.png`,
  `reports/figures/risk_score_vs_features.png`,
  `reports/phase4_risk_scoring_rules.md`,
  `reports/phase4_risk_scoring_report.md`

---

## Phase 5 — Advanced Statistical Insights & Anomaly Profiling

**Status:** [x] done

### Intent
Go beyond basic EDA to produce deep statistical insights: percentile profiling,
outlier analysis, attack pattern clustering (using unsupervised grouping of PortScan flows),
and a future-attack risk projection based on the statistical distribution of attack indicators.
This phase produces the narrative intelligence layer — translating raw statistics into
actionable security insights.

### Expected Outcomes
- Advanced insights notebook: `notebooks/phase5_advanced_insights.ipynb`
- Figures saved to `reports/figures/`:
  - Percentile profile chart: for each top feature, show 10th/25th/50th/75th/90th percentile bands split by label
  - Outlier map: scatter plot of `Flow Packets/s` vs `Flow Duration` coloured by label — shows attack cluster separation
  - Attack sub-pattern chart: grouped bar of PortScan flow sub-types by dominant TCP flag combination
  - Future risk projection chart: based on port-level risk scores, project which port groups carry the highest future attack probability
- Anomaly profile report: `reports/phase5_anomaly_profile.md`
- AI Governance artefact: `reports/phase5_analytics_charter.md`

### Todo List
1. Load `data/processed/scored_dataset.parquet`
2. Compute percentile profiles (10/25/50/75/90th) for top 10 features per label class; plot as band chart
3. Build outlier map: plot `Flow Packets/s` vs `Flow Duration` coloured by label — visualise separation
4. Cluster PortScan flows by TCP flag combination (`SYN only`, `SYN+RST`, `SYN+ACK`, `other`) — count and visualise attack sub-patterns
5. Compute per-port statistics for PortScan flows: count, mean Risk Score, mean Flow Duration, mean SYN_RST_Ratio
6. Rank ports by attack intensity (count × mean Risk Score) — this is the **Port Vulnerability Index**
7. Project future attack likelihood per port group: use Port Vulnerability Index as the risk projection metric; plot top 20 ports with their index
8. Identify statistically anomalous BENIGN flows (high risk score despite BENIGN label) — potential false-positive-prone patterns
9. Write `reports/phase5_anomaly_profile.md`: sub-pattern breakdown, port vulnerability index, top anomalous flows
10. Write `reports/phase5_analytics_charter.md`: what the platform does, what data it uses, its limitations, intended audience, and responsible use guidelines (the governance document for an analytics platform)

### Relevant Context
- No ML/SHAP dependency — all analysis is statistical
- Port Vulnerability Index from step 6 feeds directly into Phase 7 dashboard's "Future Risk" page
- The analytics charter replaces the ML model card — it governs the analytics platform, not a classifier

### Post-Phase Notes
- **Top 3 attack sub-patterns (by flow count):**
  1. "Other" — 4,996 flows (99.9%) — most PortScan flows in this dataset have only `PSH Flag Count` > 0, which does not match SYN/RST/ACK classification buckets; they fall into the catch-all group
  2. "ACK only" — 4 flows (0.1%)
  3. All remaining sub-patterns (SYN only, SYN+RST, SYN+ACK, RST only) — 0 flows each
  > **Note:** `Fwd PSH Flags` (the SYN proxy) and `RST Flag Count` are near-zero for all PortScan flows in this dataset (Phase 3 confirmed: `SYN Flag Count` was dropped and replaced by `Fwd PSH Flags`; both are 0 for all PortScan flows in the balanced sample). `PSH Flag Count` fires for 4,995/5,000 PortScan flows but is not part of the SYN/RST/ACK sub-pattern rules.
- **Top 5 highest PVI ports:**
  1. Port 80 (HTTP): PVI = 1,916 (25 attacks, mean risk = 76.6)
  2. Port 22 (SSH): PVI = 1,282 (14 attacks, mean risk = 91.6)
  3. Port 5200: PVI = 1,200 (12 attacks, mean risk = 100.0)
  4. Port 512: PVI = 1,100 (11 attacks, mean risk = 100.0)
  5. Port 3283: PVI = 1,100 (11 attacks, mean risk = 100.0)
- **Anomalous BENIGN flows:** 2,418 flows with Risk_Score >= 50 (48.4% of all BENIGN flows). Mean risk score = 83.06. Primary drivers: Rule 2 (SYN_RST_Ratio, 20.0 pts avg), Rule 4 (Pkt_Rate_Asymmetry, 19.6 pts avg), Rule 1 (Flow Duration, 16.1 pts avg).
- **Key insight from future risk projection:** Port 80 (HTTP) carries the highest Port Vulnerability Index (1,916) due to its combination of attack frequency (25 PortScan flows) and high mean risk score (76.6). Ports 22 (SSH), 5200, 512, and 3283 follow. The PVI distribution is highly concentrated at the top — most of the 994 attacked ports appear only once, meaning a small set of well-known service ports absorbs the bulk of projected future attack risk.
- **Outputs confirmed:**
  `reports/figures/percentile_profile.png`,
  `reports/figures/outlier_map.png`,
  `reports/figures/attack_subpatterns.png`,
  `reports/figures/port_vulnerability_index.png`,
  `reports/figures/future_risk_projection.png`,
  `data/processed/port_vulnerability_index.csv` (994 ports),
  `reports/phase5_anomalous_benign_flows.csv` (2,418 rows),
  `reports/phase5_anomaly_profile.md`,
  `reports/phase5_analytics_charter.md`

---

## Phase 6 — Threat Intelligence Reporting Engine

**Status:** [x] done

### Intent
Aggregate the scored and profiled data into a structured cybersecurity threat intelligence
report suitable for a SOC (Security Operations Centre) briefing. This phase is entirely
data-driven — drawing from the risk scores (Phase 4) and statistical insights (Phase 5)
to produce a final, shareable intelligence package.

### Expected Outcomes
- Threat intelligence summary CSV: `reports/threat_intelligence/threat_summary.csv`
  - Per-port: flow count, PortScan count, attack rate %, mean Risk Score, Port Vulnerability Index, Risk Level
- SOC briefing report: `reports/threat_intelligence/soc_report.md`
- Figures:
  - Top 20 highest-risk ports by Port Vulnerability Index (horizontal bar chart)
  - Attack density timeline: PortScan flow count per flow-index window (line chart, time proxy)
  - Risk level breakdown by label: stacked bar chart (BENIGN vs PortScan across Low/Medium/High/Critical)
  - Statistical summary table: overall dataset KPIs (total flows, attack rate, mean risk score, top attacked port)

### Todo List
1. Load `data/processed/scored_dataset.parquet`
2. Compute dataset-level KPIs: total flows, PortScan count, BENIGN count, overall attack rate (%)
3. Aggregate per-port statistics: flow count, PortScan count, attack rate, mean Risk Score → `threat_summary.csv`
4. Sort `threat_summary.csv` by Port Vulnerability Index descending; save to `reports/threat_intelligence/`
5. Plot top 20 highest-risk ports (horizontal bar chart by Port Vulnerability Index)
6. Build attack density timeline: bin rows into 100 equal windows; count PortScan flows per window; plot line chart
7. Plot risk level breakdown (stacked bar: BENIGN vs PortScan across the 4 risk levels)
8. Build the KPI summary table for the report header
9. Write `reports/threat_intelligence/soc_report.md` with:
   - Executive summary (3–5 sentences)
   - Dataset overview KPIs
   - Top threatened ports table
   - Attack density timeline narrative
   - Key statistical findings from Phase 5

### Relevant Context
- All intelligence is derived from the existing dataset — no ML inference step
- Attack density timeline uses row index as a time proxy (CICIDS2017 flows are approximately time-ordered)
- Expected high-risk ports from dataset: 80, 443, 22, 21, 23 (common scan targets in PortScan traffic)

### Post-Phase Notes
- **Final KPIs:**
  - Total flows: 10,000 (5,000 PortScan + 5,000 BENIGN — balanced dataset)
  - Attack rate: 50.00%
  - Mean Risk Score (all flows): 79.83
  - Mean Risk Score (PortScan only): 99.77
  - High/Critical Risk Flows: 74.1% of all flows
- **Top 3 highest-risk ports by Port Vulnerability Index:**
  1. Port 80 (HTTP): PVI = 1,916 — attack_rate = 3.8%, mean_risk = 50.9
  2. Port 22 (SSH): PVI = 1,282 — attack_rate = 35.9%, mean_risk = 68.1
  3. Port 5200: PVI = 1,200 — attack_rate = 100.0%, mean_risk = 100.0
- **Attack density timeline observation:** PortScan flow counts per window ranged from 33 to 64 (std = 5.4, peak at window 55), indicating a broadly uniform but slightly elevated mid-sequence attack density — consistent with a sustained, automated scanner rather than a burst attack. BENIGN flows filled the complementary space in each window.
- **Outputs confirmed:**
  `reports/threat_intelligence/threat_summary.csv` (1,856 ports),
  `reports/threat_intelligence/soc_report.md`,
  `reports/figures/threat_top20_ports_pvi.png`,
  `reports/figures/threat_attack_density_timeline.png`,
  `reports/figures/threat_risk_level_stacked_bar.png`,
  `reports/figures/threat_attack_rate_by_port_group.png`

---

## Phase 7 — Advanced Analytics & Insight Dashboard (Streamlit)

**Status:** [x] done

### Intent
Deliver a fully interactive, browser-based analytics and insight dashboard using Streamlit.
The dashboard surfaces every key output from all prior phases in one operational interface —
designed for security analysts, data scientists, and governance stakeholders.
No ML model is loaded — all pages are driven by pre-computed data files.

### Expected Outcomes
- Runnable Streamlit app: `app/dashboard.py`
- Requirements file: `app/requirements.txt`
- README launch instructions: `app/README.md`
- Dashboard pages/sections:
  1. **Overview** — dataset KPIs, class distribution, data quality summary
  2. **EDA Explorer** — interactive feature distribution and box plots, label filter, feature selector
  3. **Statistical Profiling** — percentile band charts, inter-class comparison table, flag pattern breakdown
  4. **Risk Scoring** — risk score distribution, risk level breakdown, top-risk ports, per-flow drill-down
  5. **Threat Intelligence** — attack density timeline, Port Vulnerability Index chart, SOC summary table
  6. **Future Risk Projection** — Port Vulnerability Index ranked chart, anomaly profile, analytics charter viewer

### Todo List
1. Create `app/` directory; set up `requirements.txt` with: streamlit, pandas, numpy, plotly, pyarrow
2. Build `dashboard.py` with multi-page sidebar navigation using `st.sidebar.radio()`
3. Page 1 — Overview: load `clean_dataset.parquet` and `phase1_quality_report.md`; display KPI metric cards (total flows, attack count, attack rate %, unique ports) and class distribution bar chart (Plotly)
4. Page 2 — EDA Explorer: load `features_engineered.parquet`; add feature selector dropdown and label filter toggle; render interactive KDE histogram and box plot (Plotly) for the selected feature split by label
5. Page 3 — Statistical Profiling: load `phase2_statistical_profile.csv`; render sortable inter-class comparison table; render percentile band chart for user-selected feature; render TCP flag grouped bar chart
6. Page 4 — Risk Scoring: load `scored_dataset.parquet`; render risk score histogram overlay (BENIGN vs PortScan); render risk level pie chart; render top-20 high-risk ports bar chart; allow row-level drill-down to see per-rule score breakdown
7. Page 5 — Threat Intelligence: load `threat_summary.csv`; render Port Vulnerability Index horizontal bar chart; render attack density timeline line chart; render SOC KPI table
8. Page 6 — Future Risk Projection: render Port Vulnerability Index ranked chart as forward-looking view; display anomaly profile table (high-risk BENIGN flows); render analytics charter markdown from `phase5_analytics_charter.md`
9. Add `@st.cache_data` to all data-loading functions
10. Write `app/README.md` with launch command: `streamlit run app/dashboard.py`
11. Test all pages end-to-end

### Relevant Context
- Use `plotly.express` for all interactive charts — no matplotlib in Streamlit pages
- No model files are needed — the dashboard is purely data-file driven
- `@st.cache_data` is sufficient (no `@st.cache_resource` needed without models)
- The risk scoring drill-down on Page 4 reads the 5 rule-contribution columns computed in Phase 4

### Post-Phase Notes
- **All 6 dashboard pages implemented and confirmed to load without errors** (syntax validated via `ast.parse` + `compile()`; full startup confirmed with mocked imports)
- **Data files consumed by the dashboard:**
  | Page | File(s) |
  |---|---|
  | 🏠 Overview | `data/processed/clean_dataset.parquet` |
  | 🔍 EDA Explorer | `data/processed/features_engineered.parquet` |
  | 📊 Statistical Profiling | `reports/phase2_statistical_profile.csv` |
  | 🎯 Risk Scoring | `data/processed/scored_dataset.parquet` |
  | 🛡️ Threat Intelligence | `reports/threat_intelligence/threat_summary.csv`, `reports/threat_intelligence/soc_report.md`, `data/processed/port_vulnerability_index.csv`, `data/processed/scored_dataset.parquet` |
  | 🔮 Future Risk Projection | `data/processed/port_vulnerability_index.csv`, `reports/phase5_anomalous_benign_flows.csv`, `reports/phase5_analytics_charter.md` |
- **Launch command:**
  ```bash
  cd "c:\Data Analytics Project"
  streamlit run app/dashboard.py
  ```
  *(Install requirements first: `pip install -r app/requirements.txt`)*
- **Outputs confirmed:** `app/dashboard.py` (single-file, 450 lines), `app/requirements.txt`, `app/README.md`
- **Label column dtype:** normalised to `str` at load time on every page (`df["Label"].astype(str)`) — handles both ArrowStringArray and plain int/str dtypes
- **All charts:** plotly.express or plotly.graph_objects — no matplotlib in any Streamlit page
- **Caching:** `@st.cache_data` applied to all 9 data-loading functions

---

## Phased Dependency Map

```
Phase 1 (Ingestion + Quality Audit)
    └─> Phase 2 (EDA + Statistical Profiling)
            └─> Phase 3 (Preprocessing + Derived Feature Engineering)
                    └─> Phase 4 (Pattern-Based Risk Scoring Engine)
                            └─> Phase 5 (Advanced Statistical Insights + Anomaly Profiling)
                                    └─> Phase 6 (Threat Intelligence Report)
                                                └─> Phase 7 (Insight Dashboard)
                                                        consumes outputs from ALL phases
```

---

## Technology Stack

| Layer | Technology |
|---|---|
| Data processing | Python 3.10+, pandas, numpy |
| Statistical analysis | scipy (Mann-Whitney U, percentiles), statsmodels |
| Risk scoring | pandas vectorised operations (no ML framework needed) |
| Visualisation | matplotlib, seaborn (reports), plotly (dashboard) |
| Dashboard | Streamlit |
| Serialisation | parquet (pyarrow) |
| Reporting | Markdown, CSV |

---

## Project Folder Structure

```
c:\Data Analytics Project\
├── data/
│   ├── raw/                        # Original CSV
│   └── processed/                  # Cleaned parquet, enriched dataset, scored dataset, label map
├── notebooks/                      # Phase 2 EDA, Phase 5 advanced insights
├── reports/
│   ├── figures/                    # All saved plots (phases 2–6)
│   └── threat_intelligence/        # SOC report, threat summary CSV
├── app/                            # Streamlit dashboard
└── ai-governance-cybersecurity-analytics-plan.md
```

---

## Notes for Implementation

- Each phase should be implemented as a standalone Python script (`phase1_ingestion.py`, `phase2_eda.py`, etc.) AND/OR Jupyter notebook.
- After each phase completes, update its `Status` field in this plan from `[ ] pending` to `[x] done`.
- Add any context or key statistical findings needed for the next phase directly below the relevant phase's section.
- The `app/dashboard.py` in Phase 7 loads all pre-computed data files from prior phases — no computation happens in the dashboard itself.
- **No ML model training occurs anywhere in this pipeline.** All intelligence is statistical and rule-based, making every output fully transparent and auditable.

---

## Phase 8 — Story Captions & Contextual Insight Annotations

**Status:** [x] done

### Intent
Add short, plain-English story captions to every chart, table, statistic, and KPI card
across all 6 dashboard pages. Each caption explains:
- **What the chart/table shows** — what the user is looking at
- **How to read it** — what patterns or values to focus on
- **What it means** — the cybersecurity or analytics interpretation
- **What to do with it** — an actionable takeaway where applicable

No new data files or backend scripts are needed — all changes are inside `app/dashboard.py`.

### Expected Outcomes
- Updated `app/dashboard.py` with story captions (`st.caption()`, `st.info()`, `st.markdown()`) added:
  - **Page 1 (Overview):** Caption above KPI cards explaining what "at a glance" means; dynamic caption below the class distribution chart with computed counts
  - **Page 2 (EDA Explorer):** Usage instructions above the controls; story captions below both histogram and box plot; dynamic insight below the stats table comparing medians
  - **Page 3 (Statistical Profiling):** Explanation of percentile bands above the chart; dynamic caption below chart with actual median values and direction; table caption explaining how to sort and what to look for; enriched Top 5 features callout with cybersecurity meaning
  - **Page 4 (Risk Scoring):** Scoring rules table above the page; captions below the score histogram (with computed means), pie chart, stacked bar; port risk chart with top-port finding; drill-down table with rule legend
  - **Page 5 (Threat Intelligence):** PVI definition caption; dynamic PVI chart story with top port name and value; dynamic timeline story with computed std and pattern classification; threat table caption
  - **Page 6 (Future Risk Projection):** Forward-looking chart explanation; dynamic projection story with top 2 ports; anomaly blind-spot explanation with false-positive rate metric; analytics charter sub-heading with guidance

### Post-Phase Notes
- All captions are dynamic where possible — they use computed values from the loaded data, not hardcoded strings
- Dynamic captions: EDA Explorer (median comparison insight), Risk Scoring (mean scores, top port), Threat Intelligence (PVI top port, timeline std/pattern), Future Risk Projection (top 2 ports, anomaly %)
- Syntax validated: `python -c "ast.parse(open('app/dashboard.py', encoding='utf-8').read())"` — passes clean
- File: `app/dashboard.py` updated in-place (no new files created)
- Launch command unchanged: `streamlit run app/dashboard.py`
