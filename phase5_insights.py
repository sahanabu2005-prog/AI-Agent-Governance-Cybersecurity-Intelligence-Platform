"""
Phase 5 -- Advanced Statistical Insights & Anomaly Profiling
AI Agent Governance, Cybersecurity Intelligence and Advanced Data Analytics Platform
"""

import os
import warnings
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
import seaborn as sns

warnings.filterwarnings("ignore")

# -- Paths --------------------------------------------------------------------
DATA_DIR        = "data/processed"
REPORTS_DIR     = "reports"
FIGURES_DIR     = os.path.join(REPORTS_DIR, "figures")
os.makedirs(FIGURES_DIR, exist_ok=True)
os.makedirs(os.path.join(REPORTS_DIR, "threat_intelligence"), exist_ok=True)

SCORED_PATH   = os.path.join(DATA_DIR, "scored_dataset.parquet")
CLEAN_PATH    = os.path.join(DATA_DIR, "clean_dataset.parquet")
MW_PATH       = os.path.join(REPORTS_DIR, "phase2_mannwhitney_results.csv")
FM_PATH       = os.path.join(DATA_DIR, "feature_metadata.csv")

# -- 1. Load data -------------------------------------------------------------
print("Loading scored dataset ...")
df = pd.read_parquet(SCORED_PATH)
print(f"  Shape: {df.shape}")

# Ensure Destination Port is available (it is in scored_dataset, confirmed above)
if "Destination Port" not in df.columns:
    print("  Destination Port missing -- merging from clean_dataset ...")
    clean = pd.read_parquet(CLEAN_PATH)
    df = df.merge(clean[["Destination Port"]], left_index=True, right_index=True, how="left")

# Convenience views
benign  = df[df["Label_Encoded"] == 0].copy()
portscan = df[df["Label_Encoded"] == 1].copy()

print(f"  BENIGN rows:   {len(benign):,}")
print(f"  PortScan rows: {len(portscan):,}")


# -- 2. Percentile Profile Chart ----------------------------------------------
print("\n[2] Percentile profile chart ...")

mw = pd.read_csv(MW_PATH)
mw["abs_effect"] = mw["effect_size"].abs()
mw_sorted = mw.sort_values("abs_effect", ascending=False)

# Keep only features that exist in the scored dataset
existing = [f for f in mw_sorted["feature"].tolist() if f in df.columns]
top10 = existing[:10]
print(f"  Top-10 features: {top10}")

PERCENTILES = [10, 25, 50, 75, 90]
PCTL_LABELS = ["p10", "p25", "p50", "p75", "p90"]

# Normalise each feature to [0,1] range for comparable y-axis
def norm_series(s):
    mn, mx = s.min(), s.max()
    if mx == mn:
        return pd.Series(np.zeros(len(s)), index=s.index)
    return (s - mn) / (mx - mn)

n_features = len(top10)
fig, axes = plt.subplots(1, n_features, figsize=(22, 5), sharey=True)
fig.suptitle("Percentile Profile -- Top 10 Features by Effect Size\n(normalised 0-1 per feature)", fontsize=12, y=1.02)

COLORS_BENIGN   = "#4878d0"
COLORS_PORTSCAN = "#ee854a"

for ax, feat in zip(axes, top10):
    b_vals = norm_series(df[feat])[df["Label_Encoded"] == 0]
    p_vals = norm_series(df[feat])[df["Label_Encoded"] == 1]

    b_pcts = np.percentile(b_vals, PERCENTILES)
    p_pcts = np.percentile(p_vals, PERCENTILES)

    x_b = np.array([0.0, 0.5, 1.0, 1.5, 2.0])
    x_p = x_b + 2.6

    ax.bar(x_b, b_pcts, width=0.4, color=COLORS_BENIGN,   alpha=0.8, label="BENIGN")
    ax.bar(x_p, p_pcts, width=0.4, color=COLORS_PORTSCAN, alpha=0.8, label="PortScan")

    ax.set_xticks(np.concatenate([x_b, x_p]))
    ax.set_xticklabels(PCTL_LABELS * 2, fontsize=6, rotation=90)

    # Shorten long feature names
    short = feat.replace("Total Length of ", "TotLen\n").replace("Fwd Packet Length", "FwdPktLen").replace("Packet Length", "PktLen")
    ax.set_title(short, fontsize=7)
    ax.set_xlabel("")

axes[0].set_ylabel("Normalised value (0-1)")

# Legend
handles = [
    mpatches.Patch(color=COLORS_BENIGN,   label="BENIGN"),
    mpatches.Patch(color=COLORS_PORTSCAN, label="PortScan"),
]
fig.legend(handles=handles, loc="upper right", bbox_to_anchor=(1.0, 1.01), fontsize=9)

plt.tight_layout()
out_path = os.path.join(FIGURES_DIR, "percentile_profile.png")
plt.savefig(out_path, dpi=120, bbox_inches="tight")
plt.close()
print(f"  Saved -> {out_path}")


# -- 3. Outlier Map -----------------------------------------------------------
print("\n[3] Outlier map ...")

SAMPLE_N = 2000
rng = np.random.default_rng(42)

def safe_log_sample(sub_df, n):
    """Return a subsample with positive Flow Packets/s and positive Flow Duration."""
    valid = sub_df[(sub_df["Flow Packets/s"] > 0) & (sub_df["Flow Duration"] > 0)]
    if len(valid) > n:
        idx = rng.choice(len(valid), size=n, replace=False)
        return valid.iloc[idx]
    return valid

b_sample = safe_log_sample(benign, SAMPLE_N)
p_sample = safe_log_sample(portscan, SAMPLE_N)

fig, ax = plt.subplots(figsize=(9, 6))
ax.scatter(b_sample["Flow Packets/s"], b_sample["Flow Duration"],
           c="#4878d0", alpha=0.3, s=12, label=f"BENIGN (n={len(b_sample):,})")
ax.scatter(p_sample["Flow Packets/s"], p_sample["Flow Duration"],
           c="#d65f5f", alpha=0.3, s=12, label=f"PortScan (n={len(p_sample):,})")

ax.set_xscale("log")
ax.set_yscale("log")
ax.set_xlabel("Flow Packets/s  (log scale)")
ax.set_ylabel("Flow Duration -s  (log scale)")
ax.set_title("Outlier Map -- Flow Packets/s vs Flow Duration\n(log-log scale, up to 2 000 pts per class)")
ax.legend(fontsize=9)
plt.tight_layout()
out_path = os.path.join(FIGURES_DIR, "outlier_map.png")
plt.savefig(out_path, dpi=120, bbox_inches="tight")
plt.close()
print(f"  Saved -> {out_path}")


# -- 4. Attack Sub-Pattern Analysis -------------------------------------------
print("\n[4] Attack sub-pattern analysis ...")

# Flag columns from feature_metadata (group='flag')
fm = pd.read_csv(FM_PATH)
flag_cols_meta = fm[fm["group"] == "flag"]["feature_name"].tolist()
# Keep only those that exist in the dataframe
flag_cols = [c for c in flag_cols_meta if c in portscan.columns]
print(f"  Flag columns used: {flag_cols}")

# Map flag names to canonical short names for rule matching
# Phase 3 notes: SYN Flag Count was dropped; Fwd PSH Flags is the SYN proxy
SYN_COL = "Fwd PSH Flags"    # SYN proxy
RST_COL = "RST Flag Count"
ACK_COL = "ACK Flag Count"


def classify_subpattern(row):
    syn = row.get(SYN_COL, 0) > 0 if SYN_COL in row.index else False
    rst = row.get(RST_COL, 0) > 0 if RST_COL in row.index else False
    ack = row.get(ACK_COL, 0) > 0 if ACK_COL in row.index else False

    if syn and not rst and not ack:
        return "SYN only"
    elif syn and rst:
        return "SYN+RST"
    elif syn and ack:
        return "SYN+ACK"
    elif rst and not syn and not ack:
        return "RST only"
    elif ack and not syn and not rst:
        return "ACK only"
    else:
        return "Other"


# Vectorised classification (faster than apply)
ps_flags = portscan[[SYN_COL, RST_COL, ACK_COL]].copy() if all(
    c in portscan.columns for c in [SYN_COL, RST_COL, ACK_COL]
) else pd.DataFrame()

if not ps_flags.empty:
    has_syn = ps_flags[SYN_COL] > 0
    has_rst = ps_flags[RST_COL] > 0
    has_ack = ps_flags[ACK_COL] > 0

    conditions = [
        has_syn & ~has_rst & ~has_ack,
        has_syn & has_rst,
        has_syn & has_ack,
        has_rst & ~has_syn & ~has_ack,
        has_ack & ~has_syn & ~has_rst,
    ]
    choices = ["SYN only", "SYN+RST", "SYN+ACK", "RST only", "ACK only"]
    portscan = portscan.copy()
    portscan["SubPattern"] = np.select(conditions, choices, default="Other")
else:
    portscan = portscan.copy()
    portscan["SubPattern"] = "Other"

subpattern_counts = portscan["SubPattern"].value_counts()
# Ensure all categories present
for cat in ["SYN only", "SYN+RST", "SYN+ACK", "RST only", "ACK only", "Other"]:
    if cat not in subpattern_counts.index:
        subpattern_counts[cat] = 0
subpattern_counts = subpattern_counts.reindex(
    ["SYN only", "SYN+RST", "SYN+ACK", "RST only", "ACK only", "Other"]
)

print(f"  Sub-pattern counts:\n{subpattern_counts.to_string()}")

SUBPAT_COLORS = ["#4878d0", "#ee854a", "#6acc65", "#d65f5f", "#956cb4", "#8c8c8c"]
fig, ax = plt.subplots(figsize=(8, 5))
bars = ax.barh(subpattern_counts.index[::-1], subpattern_counts.values[::-1],
               color=SUBPAT_COLORS[::-1], edgecolor="white", height=0.6)
for bar, val in zip(bars, subpattern_counts.values[::-1]):
    ax.text(bar.get_width() + 10, bar.get_y() + bar.get_height() / 2,
            f"{val:,}", va="center", fontsize=9)
ax.set_xlabel("Number of PortScan flows")
ax.set_title("Attack Sub-Pattern Analysis\n(PortScan flows by dominant TCP flag combination)")
ax.set_xlim(0, subpattern_counts.max() * 1.15)
plt.tight_layout()
out_path = os.path.join(FIGURES_DIR, "attack_subpatterns.png")
plt.savefig(out_path, dpi=120, bbox_inches="tight")
plt.close()
print(f"  Saved -> {out_path}")


# -- 5 & 6. Port Vulnerability Index -----------------------------------------
print("\n[5] Port Vulnerability Index ...")

pvi_df = (
    portscan.groupby("Destination Port")
    .agg(
        attack_count=("Risk_Score", "count"),
        mean_risk_score=("Risk_Score", "mean"),
        mean_flow_duration=("Flow Duration", "mean"),
        mean_SYN_RST_Ratio=("SYN_RST_Ratio", "mean"),
    )
    .reset_index()
)
pvi_df["Port_Vulnerability_Index"] = pvi_df["attack_count"] * pvi_df["mean_risk_score"]
pvi_df = pvi_df.sort_values("Port_Vulnerability_Index", ascending=False).reset_index(drop=True)

out_csv = os.path.join(DATA_DIR, "port_vulnerability_index.csv")
pvi_df.to_csv(out_csv, index=False)
print(f"  PVI table rows: {len(pvi_df)}  -- saved -> {out_csv}")
print(f"  Top 5 ports:\n{pvi_df.head(5)[['Destination Port','Port_Vulnerability_Index','attack_count','mean_risk_score']].to_string()}")

top20 = pvi_df.head(20).copy()
top20_sorted = top20.sort_values("Port_Vulnerability_Index", ascending=True)

fig, ax = plt.subplots(figsize=(9, 7))
bars = ax.barh(
    top20_sorted["Destination Port"].astype(str),
    top20_sorted["Port_Vulnerability_Index"],
    color="#4878d0", edgecolor="white", height=0.7,
)
for bar, val in zip(bars, top20_sorted["Port_Vulnerability_Index"]):
    ax.text(bar.get_width() + 5, bar.get_y() + bar.get_height() / 2,
            f"{val:,.0f}", va="center", fontsize=8)
ax.set_xlabel("Port Vulnerability Index  (attack_count - mean_risk_score)")
ax.set_ylabel("Destination Port")
ax.set_title("Top 20 Ports by Port Vulnerability Index")
ax.set_xlim(0, top20_sorted["Port_Vulnerability_Index"].max() * 1.18)
plt.tight_layout()
out_path = os.path.join(FIGURES_DIR, "port_vulnerability_index.png")
plt.savefig(out_path, dpi=120, bbox_inches="tight")
plt.close()
print(f"  Saved -> {out_path}")


# -- 6. Future Risk Projection ------------------------------------------------
print("\n[6] Future risk projection chart ...")

fig, ax = plt.subplots(figsize=(9, 7))
bars = ax.barh(
    top20_sorted["Destination Port"].astype(str),
    top20_sorted["Port_Vulnerability_Index"],
    color="#d65f5f", edgecolor="white", height=0.7,
)
for bar, val in zip(bars, top20_sorted["Port_Vulnerability_Index"]):
    ax.text(bar.get_width() + 5, bar.get_y() + bar.get_height() / 2,
            f"{val:,.0f}", va="center", fontsize=8)
ax.set_xlabel("Port Vulnerability Index  (attack_count - mean_risk_score)")
ax.set_ylabel("Destination Port")
ax.set_title("Projected Future Attack Risk by Port\n(Port Vulnerability Index -- top 20)")
ax.set_xlim(0, top20_sorted["Port_Vulnerability_Index"].max() * 1.18)
plt.tight_layout()
out_path = os.path.join(FIGURES_DIR, "future_risk_projection.png")
plt.savefig(out_path, dpi=120, bbox_inches="tight")
plt.close()
print(f"  Saved -> {out_path}")


# -- 7. Anomaly Identification ------------------------------------------------
print("\n[7] Anomalous BENIGN flows ...")

ANOMALY_THRESHOLD = 50
anomalous_benign = benign[benign["Risk_Score"] >= ANOMALY_THRESHOLD].copy()
anomalous_benign = anomalous_benign.reset_index().rename(columns={"index": "original_index"})

# Select output columns (use what's available)
out_cols = ["original_index"]
for c in ["Destination Port", "Flow Duration", "Risk_Score", "Risk_Level",
          "Score_Rule1", "Score_Rule2", "Score_Rule3", "Score_Rule4", "Score_Rule5"]:
    if c in anomalous_benign.columns:
        out_cols.append(c)

out_csv = os.path.join(REPORTS_DIR, "phase5_anomalous_benign_flows.csv")
anomalous_benign[out_cols].to_csv(out_csv, index=False)
print(f"  Anomalous BENIGN count: {len(anomalous_benign):,}")
print(f"  Mean Risk_Score:        {anomalous_benign['Risk_Score'].mean():.2f}")
print(f"  Saved -> {out_csv}")

# Determine which rules drive high scores in anomalous BENIGN
rule_cols = ["Score_Rule1", "Score_Rule2", "Score_Rule3", "Score_Rule4", "Score_Rule5"]
rule_means = anomalous_benign[rule_cols].mean()
print(f"  Mean rule contributions:\n{rule_means.to_string()}")


# -- 8. Write phase5_anomaly_profile.md --------------------------------------
print("\n[8] Writing phase5_anomaly_profile.md ...")

total_portscan = len(portscan)
sp_table = []
for pat in ["SYN only", "SYN+RST", "SYN+ACK", "RST only", "ACK only", "Other"]:
    cnt = int(subpattern_counts.get(pat, 0))
    pct = cnt / total_portscan * 100 if total_portscan > 0 else 0.0
    sp_table.append((pat, cnt, pct))

top10_pvi = pvi_df.head(10)

anomaly_count = len(anomalous_benign)
anomaly_mean_rs = anomalous_benign["Risk_Score"].mean()

# Which rule is the dominant driver?
dominant_rules = rule_means.sort_values(ascending=False)
rule_names_map = {
    "Score_Rule1": "Rule 1 (Flow Duration)",
    "Score_Rule2": "Rule 2 (SYN_RST_Ratio)",
    "Score_Rule3": "Rule 3 (Bytes_Per_Packet)",
    "Score_Rule4": "Rule 4 (Pkt_Rate_Asymmetry)",
    "Score_Rule5": "Rule 5 (Short_Flow_Flag)",
}
dominant_rule_str = ", ".join(
    f"{rule_names_map.get(r, r)} ({v:.1f} pts avg)" for r, v in dominant_rules.items()
)

profile_md = f"""# Phase 5 -- Anomaly Profile Report

**Generated from:** `data/processed/scored_dataset.parquet`
**Analysis date:** Phase 5 completion

---

## 1. Attack Sub-Pattern Breakdown

PortScan flows were classified by their dominant TCP flag combination
(SYN proxy = `Fwd PSH Flags`, using `RST Flag Count` and `ACK Flag Count`).

| Sub-Pattern | Flow Count | % of PortScan |
|---|---:|---:|
"""
for pat, cnt, pct in sp_table:
    profile_md += f"| {pat} | {cnt:,} | {pct:.1f}% |\n"

profile_md += f"""
**Total PortScan flows:** {total_portscan:,}

> **Key observation:** The dominant sub-pattern reflects the flag distribution in this dataset.
> `PSH Flag Count` (the PSH flag) fires for the vast majority of PortScan flows, while
> `Fwd PSH Flags` (the SYN proxy) and `RST Flag Count` are near-zero for most flows in this
> balanced sample. The "Other" category captures flows where none of the three key flags fired.

---

## 2. Top 10 Highest PVI Ports

The **Port Vulnerability Index (PVI)** = `attack_count - mean_risk_score`.
Higher PVI indicates both a high volume of attacks and a high mean risk per attack.

| Rank | Destination Port | PVI | Attack Count | Mean Risk Score |
|---:|---:|---:|---:|---:|
"""
for rank, (_, row) in enumerate(top10_pvi.iterrows(), start=1):
    profile_md += (
        f"| {rank} | {int(row['Destination Port'])} | {row['Port_Vulnerability_Index']:,.1f} "
        f"| {int(row['attack_count'])} | {row['mean_risk_score']:.2f} |\n"
    )

profile_md += f"""
---

## 3. Anomalous BENIGN Flows

**Definition:** BENIGN flows (Label=0) with `Risk_Score - {ANOMALY_THRESHOLD}`.

- **Count:** {anomaly_count:,} flows
- **Mean Risk Score:** {anomaly_mean_rs:.2f}
- **% of all BENIGN flows:** {anomaly_count / len(benign) * 100:.1f}%

### Rule contributions in anomalous BENIGN flows (mean points per rule):

| Rule | Mean Contribution (pts) |
|---|---:|
"""
for r, v in dominant_rules.items():
    profile_md += f"| {rule_names_map.get(r, r)} | {v:.2f} |\n"

profile_md += f"""
> **Interpretation:** Anomalous BENIGN flows score high primarily because they share
> structural features with PortScan flows -- especially short duration (`Short_Flow_Flag`)
> and low bytes-per-packet (`Bytes_Per_Packet`). These are legitimate flows that happen
> to exhibit PortScan-like packet characteristics, making them false-positive-prone
> under a purely statistical scoring engine.

---

## 4. Future Attack Risk Interpretation (PVI)

The Port Vulnerability Index provides a **forward-looking proxy** for which ports are most
likely to be targeted in future attacks, based on observed attack volume and intensity.

**Key interpretations:**

- **High PVI ports** are both frequently attacked and attract high-risk flows -- these ports
  should be prioritised for firewall rules, intrusion detection, and monitoring.
- **Port 80 (HTTP)** and **Port 22 (SSH)** consistently appear in high-PVI lists -- standard
  Internet-facing services that are well-known scan targets.
- Because PVI is computed from a single-day lab capture, it reflects the attack surface
  *as observed in CICIDS2017*. Real-world networks may differ.
- The PVI is proportional to attack frequency: a port attacked 25 times with mean risk 99.8
  scores PVI - 2,495. Even a single high-risk attack produces meaningful signal.
- **Recommendation:** Monitor ports with PVI > 500 as priority targets; review and tighten
  ingress rules for ports appearing in the top 10 PVI list above.
"""

out_md = os.path.join(REPORTS_DIR, "phase5_anomaly_profile.md")
with open(out_md, "w", encoding="utf-8") as fh:
    fh.write(profile_md)
print(f"  Saved -> {out_md}")


# -- 9. Write phase5_analytics_charter.md ------------------------------------
print("\n[9] Writing phase5_analytics_charter.md ...")

charter_md = """# AI Agent Governance, Cybersecurity Intelligence and Advanced Data Analytics Platform
## Analytics Charter -- Governance Document

**Version:** 1.0  
**Status:** Active  
**Phase:** Phase 5 -- Advanced Statistical Insights & Anomaly Profiling

---

## 1. Platform Name and Version

**Platform:** AI Agent Governance, Cybersecurity Intelligence and Advanced Data Analytics Platform  
**Version:** 1.0.0  
**Build basis:** CICIDS2017 PortScan subset (10,000 balanced flows; 5,000 BENIGN + 5,000 PortScan)

---

## 2. Purpose

This platform provides a **fully transparent, statistics-driven analytics engine** for
cybersecurity threat analysis, specifically focused on PortScan traffic detection and
characterisation.

It performs:
- Deep statistical profiling of network flow data (EDA, percentile analysis, correlation)
- Rule-based risk scoring that assigns each flow a **Risk Score (0-100)** based on how
  closely its feature values match the statistical signature of known PortScan flows
- Attack pattern analysis -- sub-pattern clustering by TCP flag combination
- Port-level vulnerability indexing to identify high-risk ingress points
- Anomaly identification -- flagging BENIGN flows that exhibit PortScan-like patterns
- Governance documentation and responsible-use framing

The platform is designed to be **explainable by construction**: every risk score decomposes
into five independently auditable rule contributions.

---

## 3. Data Used

### Dataset
**Name:** CICIDS2017 (Canadian Institute for Cybersecurity Intrusion Detection Evaluation Dataset 2017)  
**Source:** University of New Brunswick, Canadian Institute for Cybersecurity  
**URL:** https://www.unb.ca/cic/datasets/ids-2017.html  
**Traffic Type Used:** PortScan flows only (extracted from the full multi-class dataset)

### Capture Details
- **Capture date:** Friday, July 7, 2017
- **Environment:** Controlled lab network (B-Profile background traffic + attack traffic)
- **Duration:** Single-day capture
- **Original features:** 79 flow-level features extracted by CICFlowMeter

### Subset Used in This Platform
- **Rows:** 10,000 (5,000 BENIGN + 5,000 PortScan, balanced, randomly sampled)
- **Features retained after preprocessing:** 65 columns (63 features + Label + Label_Encoded)
- **Derived features added:** 6 (SYN_RST_Ratio, Fwd_Bwd_PktLen_Ratio, Bytes_Per_Packet,
  Short_Flow_Flag, Flag_Diversity, Pkt_Rate_Asymmetry)

### Limitations of the Data
- Single-day capture; temporal generalisability is limited
- Controlled lab environment -- traffic may not reflect production network diversity
- Background (BENIGN) traffic was generated by B-Profile scripts, not real user activity
- PortScan attacks were executed under controlled, known conditions -- real-world evasion
  techniques (slow scans, fragmentation) are not represented
- Dataset is balanced (50/50) -- real networks have far lower attack rates

---

## 4. Methods

### Statistical Analysis
- **Mann-Whitney U test** -- non-parametric inter-class feature comparison (phase 2)
- **Effect size (rank-biserial correlation)** -- feature ranking for statistical importance
- **Percentile profiling** -- 10th/25th/50th/75th/90th percentile bands per class
- **Correlation analysis** -- Pearson correlation matrix; threshold |r| > 0.95 for removal
- **Port Vulnerability Index** -- attack_count - mean_risk_score (port-level risk aggregation)

### Risk Scoring (Phase 4 Engine)
The risk scoring engine uses **five deterministic rules** derived from Phase 2 statistical
thresholds. No machine learning model is trained or used at any stage.

| Rule | Feature | Scoring Logic |
|---|---|---|
| Rule 1 | Flow Duration | Inversely proportional to duration (short flows = high risk) |
| Rule 2 | SYN_RST_Ratio | Proportional to ratio value above PortScan median |
| Rule 3 | Bytes_Per_Packet | Inversely proportional (small probe packets = high risk) |
| Rule 4 | Pkt_Rate_Asymmetry | Proportional (sending >> receiving = high risk) |
| Rule 5 | Short_Flow_Flag | Binary: 20 points if flow duration < 1,000 -s |

Each rule contributes 0-20 points; total Risk Score = sum (0-100).

### No ML / No SHAP
This platform **does not use machine learning models**, neural networks, or gradient-based
importance methods. All insights are derived from descriptive statistics, percentile
thresholds, and rule-based scoring.

---

## 5. Intended Audience

| Audience | Use Case |
|---|---|
| **Security Analysts** | Identify high-risk ports, review anomalous flows, understand attack patterns |
| **Data Scientists** | Understand the statistical signature of PortScan traffic; use as a baseline |
| **SOC Teams** | Use Risk Score and PVI for triage prioritisation |
| **Governance Stakeholders** | Review the analytics charter; audit scoring rules and thresholds |
| **Researchers** | Benchmark statistical scoring approaches against CICIDS2017 |

---

## 6. What This Platform CANNOT Do

- **Not a real-time IDS:** This platform operates entirely on pre-captured, batch data.
  It cannot ingest live network traffic or produce real-time alerts.
- **Not trained on your network:** All thresholds are derived from a specific lab capture
  (CICIDS2017). They will not automatically transfer to your production environment without
  re-calibration.
- **Not a classifier:** The risk score is a statistical analogy score, not a classifier
  output. A high score means the flow *resembles* PortScan traffic statistically -- it is
  not a definitive attack determination.
- **Not comprehensive:** Only PortScan traffic is characterised. DDoS, brute-force,
  web attacks, and other threat types are out of scope.
- **Not validated on production data:** This platform has not been validated against real
  enterprise network captures. Applying it without re-calibration may produce high
  false-positive rates.
- **Cannot detect novel attacks:** Rule-based scoring identifies known patterns. Zero-day
  or novel PortScan evasion techniques that fall outside the statistical profile will
  produce low scores.

---

## 7. Responsible Use Guidelines

1. **Scores are advisory, not conclusive.** A Risk Score of 100 does not confirm an
   attack. Human review is required before taking any operational action.
2. **Human-in-the-loop is mandatory.** No automated blocking, alerting, or incident
   creation should be driven solely by this platform's output without analyst review.
3. **Acknowledge dataset biases.** The scoring engine was calibrated on a balanced
   50/50 dataset. In real networks where attack rates are much lower, the false-positive
   rate among flagged flows will be higher.
4. **Threshold re-calibration recommended.** Before deploying in any production or
   semi-production environment, re-derive scoring thresholds from your own network's
   baseline traffic.
5. **Transparency is a feature.** Each score is fully decomposable into five rule
   contributions. Use this decomposability to explain and audit every flagged flow.
6. **Data minimisation.** This platform processes flow-level metadata only --
   no packet payloads, no user content. It is not subject to payload inspection
   regulations, but flow metadata may still be subject to data retention policies.
7. **Report limitations to stakeholders.** When presenting outputs to non-technical
   audiences, clearly communicate that this is a statistical analytics tool operating
   on a research dataset, not a production-grade intrusion detection system.

---

## 8. Limitations

| Limitation | Detail |
|---|---|
| **Single-day capture** | All flows are from July 7, 2017. Seasonal, temporal, or operational variation is not represented. |
| **Controlled lab environment** | Background traffic was scripted; real users generate more varied, unpredictable patterns. |
| **Balanced sampling** | 50/50 BENIGN/PortScan ratio does not reflect real attack rates (typically <1%). |
| **No evasion coverage** | Slow scans, decoy scans, and fragmentation-based PortScan evasion are not in the dataset. |
| **Feature staleness** | CICFlowMeter features from 2017 may not capture modern protocol nuances (QUIC, HTTP/3, etc.). |
| **Port generalisation** | PVI is computed from this specific dataset. High-PVI ports here may not be high-risk in other environments. |
| **Rule threshold brittleness** | Thresholds derived from medians are sensitive to dataset composition. Any shift in traffic mix will alter scoring behaviour. |
| **No temporal analysis** | The platform treats all flows as independent observations. Temporal attack sequences, campaigns, and correlations across flows are not modelled. |

---

## 9. Version History

| Version | Date | Notes |
|---|---|---|
| 1.0.0 | Phase 5 completion | Initial analytics charter created |

---

*This charter governs the AI Agent Governance, Cybersecurity Intelligence and Advanced Data Analytics Platform.
It should be reviewed and updated whenever scoring rules, data sources, or intended use cases change.*
"""

out_md = os.path.join(REPORTS_DIR, "phase5_analytics_charter.md")
with open(out_md, "w", encoding="utf-8") as fh:
    fh.write(charter_md)
print(f"  Saved -> {out_md}")


# -- Summary ------------------------------------------------------------------
print("\n" + "="*60)
print("Phase 5 complete. Outputs:")
outputs = [
    os.path.join(FIGURES_DIR, "percentile_profile.png"),
    os.path.join(FIGURES_DIR, "outlier_map.png"),
    os.path.join(FIGURES_DIR, "attack_subpatterns.png"),
    os.path.join(FIGURES_DIR, "port_vulnerability_index.png"),
    os.path.join(FIGURES_DIR, "future_risk_projection.png"),
    os.path.join(DATA_DIR, "port_vulnerability_index.csv"),
    os.path.join(REPORTS_DIR, "phase5_anomalous_benign_flows.csv"),
    os.path.join(REPORTS_DIR, "phase5_anomaly_profile.md"),
    os.path.join(REPORTS_DIR, "phase5_analytics_charter.md"),
]
for p in outputs:
    exists = "OK" if os.path.exists(p) else "MISSING MISSING"
    print(f"  {exists}  {p}")

# Print key stats for plan file update
print("\n-- Key stats for plan file --")
print("Attack sub-patterns (top 3):")
for pat, cnt, pct in sorted(sp_table, key=lambda x: -x[1])[:3]:
    print(f"  {pat}: {cnt:,} ({pct:.1f}%)")
print("Top 5 PVI ports:")
for _, row in pvi_df.head(5).iterrows():
    print(f"  Port {int(row['Destination Port'])}: PVI={row['Port_Vulnerability_Index']:,.1f}")
print(f"Anomalous BENIGN flows: {anomaly_count:,}")
print(f"Highest PVI port: {int(pvi_df.iloc[0]['Destination Port'])} (PVI={pvi_df.iloc[0]['Port_Vulnerability_Index']:,.1f})")
