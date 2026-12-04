"""
Phase 2 — Exploratory Data Analysis & Statistical Profiling
============================================================
Outputs
-------
reports/figures/class_distribution.png
reports/figures/kde_top10_features.png
reports/figures/boxplots_rate_flags.png
reports/figures/portscan_port_frequency.png
reports/figures/correlation_heatmap.png
reports/figures/tcp_flags_by_label.png
reports/phase2_mannwhitney_results.csv
reports/phase2_high_correlation_pairs.csv
reports/phase2_statistical_profile.csv
reports/phase2_eda_summary.md
"""

import os
import warnings
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import seaborn as sns
from scipy.stats import mannwhitneyu

warnings.filterwarnings("ignore")

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------
PARQUET = "data/processed/clean_dataset.parquet"
FIG_DIR = "reports/figures"
os.makedirs(FIG_DIR, exist_ok=True)
os.makedirs("reports", exist_ok=True)

LABEL_COL = "Label_Encoded"   # 0 = BENIGN, 1 = PortScan

# Rate-based features and flag features for box plots
RATE_FEATURES = [
    "Flow Bytes/s",
    "Flow Packets/s",
    "Fwd Packets/s",
    "Bwd Packets/s",
    "Flow Duration",
]
FLAG_FEATURES = [
    "FIN Flag Count",
    "SYN Flag Count",
    "RST Flag Count",
    "PSH Flag Count",
    "ACK Flag Count",
    "URG Flag Count",
]

print("=" * 60)
print("Phase 2 -- EDA & Statistical Profiling")
print("=" * 60)

# ---------------------------------------------------------------------------
# 1. Load data
# ---------------------------------------------------------------------------
print("\n[1] Loading clean_dataset.parquet ...")
df = pd.read_parquet(PARQUET)
print(f"    Shape: {df.shape}")

numeric_cols = df.select_dtypes(include=[np.number]).columns.tolist()
# Exclude the label column from feature lists
numeric_features = [c for c in numeric_cols if c not in (LABEL_COL, "Label")]

benign   = df[df[LABEL_COL] == 0]
portscan = df[df[LABEL_COL] == 1]
print(f"    BENIGN rows: {len(benign):,}  |  PortScan rows: {len(portscan):,}")

# ---------------------------------------------------------------------------
# 2. Class distribution bar chart
# ---------------------------------------------------------------------------
print("\n[2] Class distribution bar chart ...")
counts = df[LABEL_COL].value_counts().sort_index()
labels_txt = ["BENIGN", "PortScan"]
percentages = counts / counts.sum() * 100

fig, ax = plt.subplots(figsize=(6, 5))
bars = ax.bar(labels_txt, counts.values, color=["#3b82d4", "#ef4444"], edgecolor="white", width=0.5)
for bar, pct, cnt in zip(bars, percentages.values, counts.values):
    ax.text(bar.get_x() + bar.get_width() / 2,
            bar.get_height() + 60,
            f"{cnt:,}\n({pct:.1f}%)",
            ha="center", va="bottom", fontsize=11, fontweight="bold")
ax.set_title("Class Distribution", fontsize=14, fontweight="bold")
ax.set_ylabel("Flow Count", fontsize=12)
ax.set_ylim(0, counts.max() * 1.2)
ax.set_xlabel("Label", fontsize=12)
sns.despine()
plt.tight_layout()
plt.savefig(f"{FIG_DIR}/class_distribution.png", dpi=150)
plt.close()
print(f"    Saved -> {FIG_DIR}/class_distribution.png")

# ---------------------------------------------------------------------------
# 3. Descriptive statistics per group (printed to console)
# ---------------------------------------------------------------------------
print("\n[3] Descriptive statistics per group ...")
desc_benign   = benign[numeric_features].describe()
desc_portscan = portscan[numeric_features].describe()
print("    BENIGN describe (first 5 cols):\n",
      desc_benign.iloc[:, :5].to_string())
print("    PortScan describe (first 5 cols):\n",
      desc_portscan.iloc[:, :5].to_string())

# ---------------------------------------------------------------------------
# 4. Mann-Whitney U test for every numeric feature
# ---------------------------------------------------------------------------
print("\n[4] Mann-Whitney U tests ...")
records = []
for feat in numeric_features:
    x = benign[feat].dropna().values
    y = portscan[feat].dropna().values
    if len(x) < 2 or len(y) < 2:
        continue
    try:
        stat, p = mannwhitneyu(x, y, alternative="two-sided")
        n1, n2 = len(x), len(y)
        effect = abs(1.0 - (2.0 * stat) / (n1 * n2))
        records.append({"feature": feat, "U_statistic": stat, "p_value": p, "effect_size": effect})
    except Exception:
        pass

mw_df = pd.DataFrame(records).sort_values("effect_size", ascending=False).reset_index(drop=True)
mw_df.to_csv("reports/phase2_mannwhitney_results.csv", index=False)
print(f"    Tested {len(mw_df)} features.  Saved -> reports/phase2_mannwhitney_results.csv")
print("    Top 10 by effect size:")
print(mw_df.head(10)[["feature", "U_statistic", "p_value", "effect_size"]].to_string(index=False))

top10_features = mw_df.head(10)["feature"].tolist()

# ---------------------------------------------------------------------------
# 5. KDE / histogram for top 10 most significant features
# ---------------------------------------------------------------------------
print("\n[5] KDE plots for top-10 features ...")
fig, axes = plt.subplots(2, 5, figsize=(22, 8))
axes = axes.flatten()
palette = {0: "#3b82d4", 1: "#ef4444"}
label_names = {0: "BENIGN", 1: "PortScan"}

for i, feat in enumerate(top10_features):
    ax = axes[i]
    for lbl, color in palette.items():
        subset = df[df[LABEL_COL] == lbl][feat].dropna()
        # clip extreme outliers for readability (1st–99th percentile)
        lo, hi = np.percentile(subset, 1), np.percentile(subset, 99)
        clipped = subset.clip(lo, hi)
        sns.kdeplot(clipped, ax=ax, fill=True, alpha=0.4, color=color, label=label_names[lbl])
    ax.set_title(feat, fontsize=9, fontweight="bold")
    ax.set_xlabel("")
    ax.tick_params(labelsize=8)
    if i == 0:
        ax.legend(fontsize=8)

plt.suptitle("KDE — Top 10 Most Discriminating Features (clipped 1–99 pct)", fontsize=12, fontweight="bold")
plt.tight_layout()
plt.savefig(f"{FIG_DIR}/kde_top10_features.png", dpi=150)
plt.close()
print(f"    Saved -> {FIG_DIR}/kde_top10_features.png")

# ---------------------------------------------------------------------------
# 6. Box plots — rate-based + flag features split by label
# ---------------------------------------------------------------------------
print("\n[6] Box plots for rate + flag features ...")

box_features = RATE_FEATURES + FLAG_FEATURES
# verify all exist
box_features = [f for f in box_features if f in df.columns]

n_cols = 4
n_rows = int(np.ceil(len(box_features) / n_cols))
fig, axes = plt.subplots(n_rows, n_cols, figsize=(18, n_rows * 4))
axes = axes.flatten()

for i, feat in enumerate(box_features):
    ax = axes[i]
    data_plot = []
    tick_labels = []
    for lbl, name in label_names.items():
        vals = df[df[LABEL_COL] == lbl][feat].dropna()
        # clip to 99th percentile for readability
        vals = vals.clip(upper=np.percentile(vals, 99))
        data_plot.append(vals)
        tick_labels.append(name)
    bp = ax.boxplot(data_plot, patch_artist=True, widths=0.5,
                    boxprops=dict(facecolor="#e0e7ef"),
                    medianprops=dict(color="#1d3557", linewidth=2))
    # colour boxes
    colors = ["#3b82d4", "#ef4444"]
    for patch, color in zip(bp["boxes"], colors):
        patch.set_facecolor(color)
        patch.set_alpha(0.6)
    ax.set_xticklabels(tick_labels, fontsize=10)
    ax.set_title(feat, fontsize=10, fontweight="bold")
    ax.tick_params(labelsize=9)

# hide unused axes
for j in range(len(box_features), len(axes)):
    axes[j].set_visible(False)

plt.suptitle("Box Plots — Rate & Flag Features by Label (capped 99th pct)", fontsize=13, fontweight="bold")
plt.tight_layout()
plt.savefig(f"{FIG_DIR}/boxplots_rate_flags.png", dpi=150)
plt.close()
print(f"    Saved -> {FIG_DIR}/boxplots_rate_flags.png")

# ---------------------------------------------------------------------------
# 7. Destination port frequency for PortScan flows (top 30)
# ---------------------------------------------------------------------------
print("\n[7] PortScan destination port frequency ...")
port_counts = portscan["Destination Port"].value_counts().head(30)

fig, ax = plt.subplots(figsize=(14, 6))
ax.bar(port_counts.index.astype(str), port_counts.values, color="#ef4444", edgecolor="white")
ax.set_title("PortScan — Top 30 Destination Ports by Flow Count", fontsize=13, fontweight="bold")
ax.set_xlabel("Destination Port", fontsize=11)
ax.set_ylabel("PortScan Flow Count", fontsize=11)
ax.tick_params(axis="x", rotation=70, labelsize=8)
sns.despine()
plt.tight_layout()
plt.savefig(f"{FIG_DIR}/portscan_port_frequency.png", dpi=150)
plt.close()
print(f"    Saved -> {FIG_DIR}/portscan_port_frequency.png")

# ---------------------------------------------------------------------------
# 8. High-correlation pairs (Pearson > 0.95)
# ---------------------------------------------------------------------------
print("\n[8] High-correlation feature pairs (|r| > 0.95) ...")
corr_matrix = df[numeric_features].corr(method="pearson").abs()
upper = corr_matrix.where(np.triu(np.ones(corr_matrix.shape), k=1).astype(bool))
high_corr = (
    upper.stack()
    .reset_index()
    .rename(columns={"level_0": "feature_a", "level_1": "feature_b", 0: "correlation"})
)
high_corr = high_corr[high_corr["correlation"] > 0.95].sort_values("correlation", ascending=False).reset_index(drop=True)
high_corr.to_csv("reports/phase2_high_correlation_pairs.csv", index=False)
print(f"    Found {len(high_corr)} highly correlated pairs.  Saved -> reports/phase2_high_correlation_pairs.csv")
print(high_corr.head(10).to_string(index=False))

# ---------------------------------------------------------------------------
# 9. Statistical profiling table
# ---------------------------------------------------------------------------
print("\n[9] Statistical profiling table ...")
profile_records = []
for feat in numeric_features:
    b = benign[feat].dropna()
    p = portscan[feat].dropna()
    profile_records.append({
        "feature":         feat,
        "benign_mean":     b.mean(),
        "benign_median":   b.median(),
        "benign_std":      b.std(),
        "benign_min":      b.min(),
        "benign_max":      b.max(),
        "portscan_mean":   p.mean(),
        "portscan_median": p.median(),
        "portscan_std":    p.std(),
        "portscan_min":    p.min(),
        "portscan_max":    p.max(),
    })
profile_df = pd.DataFrame(profile_records)
profile_df.to_csv("reports/phase2_statistical_profile.csv", index=False)
print(f"    Saved {len(profile_df)} feature rows -> reports/phase2_statistical_profile.csv")

# ---------------------------------------------------------------------------
# 10. Correlation heatmap — top 20 features by variance
# ---------------------------------------------------------------------------
print("\n[10] Correlation heatmap (top 20 by variance) ...")
variances = df[numeric_features].var().sort_values(ascending=False)
top20_var = variances.head(20).index.tolist()
corr20 = df[top20_var].corr(method="pearson")

fig, ax = plt.subplots(figsize=(14, 12))
mask = np.triu(np.ones_like(corr20, dtype=bool))
sns.heatmap(
    corr20, mask=mask, ax=ax,
    cmap="coolwarm", center=0, vmin=-1, vmax=1,
    annot=True, fmt=".2f", annot_kws={"size": 7},
    linewidths=0.4, square=True,
    cbar_kws={"shrink": 0.7},
)
ax.set_title("Feature Correlation Heatmap — Top 20 Features by Variance", fontsize=13, fontweight="bold")
plt.tight_layout()
plt.savefig(f"{FIG_DIR}/correlation_heatmap.png", dpi=150)
plt.close()
print(f"    Saved -> {FIG_DIR}/correlation_heatmap.png")

# ---------------------------------------------------------------------------
# 11. TCP flag grouped bar chart (mean per label)
# ---------------------------------------------------------------------------
print("\n[11] TCP flag grouped bar chart ...")
tcp_flags = [f for f in FLAG_FEATURES if f in df.columns]
flag_means = df.groupby(LABEL_COL)[tcp_flags].mean()

x = np.arange(len(tcp_flags))
width = 0.35

fig, ax = plt.subplots(figsize=(12, 6))
ax.bar(x - width / 2, flag_means.loc[0].values, width, label="BENIGN",   color="#3b82d4", alpha=0.85)
ax.bar(x + width / 2, flag_means.loc[1].values, width, label="PortScan", color="#ef4444", alpha=0.85)
ax.set_xticks(x)
ax.set_xticklabels([f.replace(" Flag Count", "") for f in tcp_flags], fontsize=11)
ax.set_ylabel("Mean Flag Count per Flow", fontsize=11)
ax.set_title("TCP Flag Counts — Mean per Label Class", fontsize=13, fontweight="bold")
ax.legend(fontsize=11)
sns.despine()
plt.tight_layout()
plt.savefig(f"{FIG_DIR}/tcp_flags_by_label.png", dpi=150)
plt.close()
print(f"    Saved -> {FIG_DIR}/tcp_flags_by_label.png")

# ---------------------------------------------------------------------------
# 12. Write EDA summary markdown
# ---------------------------------------------------------------------------
print("\n[12] Writing phase2_eda_summary.md ...")

# Gather values for the summary
top5 = mw_df.head(5)
n_high_corr = len(high_corr)

# Key PortScan medians
ps_profile = profile_df.set_index("feature")
def ps_med(feat):
    if feat in ps_profile.index:
        return f"{ps_profile.loc[feat, 'portscan_median']:.4g}"
    return "N/A"

def be_med(feat):
    if feat in ps_profile.index:
        return f"{ps_profile.loc[feat, 'benign_median']:.4g}"
    return "N/A"

# High-corr pairs list for the summary (top 20 max)
hc_lines = ""
for _, row in high_corr.head(20).iterrows():
    hc_lines += f"- `{row['feature_a']}` ↔ `{row['feature_b']}` (r = {row['correlation']:.4f})\n"

# Top 5 discriminating features table
top5_lines = "| Rank | Feature | Effect Size | p-value |\n|------|---------|-------------|----------|\n"
for rank, (_, row) in enumerate(top5.iterrows(), 1):
    top5_lines += f"| {rank} | {row['feature']} | {row['effect_size']:.4f} | {row['p_value']:.2e} |\n"

# Flag means for signature
syn_be = flag_means.loc[0, "SYN Flag Count"] if "SYN Flag Count" in flag_means.columns else "N/A"
syn_ps = flag_means.loc[1, "SYN Flag Count"] if "SYN Flag Count" in flag_means.columns else "N/A"
rst_be = flag_means.loc[0, "RST Flag Count"] if "RST Flag Count" in flag_means.columns else "N/A"
rst_ps = flag_means.loc[1, "RST Flag Count"] if "RST Flag Count" in flag_means.columns else "N/A"

summary_md = f"""# Phase 2 — EDA & Statistical Profiling Summary

## 1. Class Distribution

| Label | Count | Percentage |
|-------|-------|------------|
| BENIGN | {len(benign):,} | {len(benign)/len(df)*100:.1f}% |
| PortScan | {len(portscan):,} | {len(portscan)/len(df)*100:.1f}% |

The dataset is **perfectly balanced** (50/50), eliminating class imbalance as a confounding factor
in statistical comparisons. All subsequent per-class statistics are directly comparable.

---

## 2. Top 10 Most Discriminating Features (Mann-Whitney U)

{top5_lines}

Full ranked results: `reports/phase2_mannwhitney_results.csv`

The Mann-Whitney U test was used (non-parametric) because network flow features are
heavily skewed and non-normally distributed. Effect size = |1 - 2U/(n₁·n₂)|, ranging 0–1.

Top 10 features:
{chr(10).join(f"- **{f}**" for f in top10_features)}

---

## 3. PortScan Statistical Signature

PortScan flows exhibit a highly consistent and distinct statistical fingerprint:

| Feature | BENIGN Median | PortScan Median |
|---------|--------------|-----------------|
| Flow Duration | {be_med("Flow Duration")} µs | {ps_med("Flow Duration")} µs |
| Flow Packets/s | {be_med("Flow Packets/s")} | {ps_med("Flow Packets/s")} |
| SYN Flag Count | {be_med("SYN Flag Count")} | {ps_med("SYN Flag Count")} |
| RST Flag Count | {be_med("RST Flag Count")} | {ps_med("RST Flag Count")} |
| Flow Bytes/s | {be_med("Flow Bytes/s")} | {ps_med("Flow Bytes/s")} |
| Bwd Packet Length Mean | {be_med("Bwd Packet Length Mean")} | {ps_med("Bwd Packet Length Mean")} |

**Key signature properties:**
- **Short duration:** PortScan flows are typically very brief (probe-and-move-on behaviour)
- **High packet rate:** Rapid successive probes inflate `Flow Packets/s`
- **SYN + RST pattern:** TCP SYN sent for probing; RST received on closed ports — both elevated vs BENIGN
- **Low backward byte size:** Closed/filtered ports return minimal data; `Bwd Packet Length Mean` near zero
- **Wide port range:** Destination ports span a broad range (top 30 shown in `portscan_port_frequency.png`)

TCP Flag mean comparison:
- SYN: BENIGN={syn_be:.4f}, PortScan={syn_ps:.4f}
- RST: BENIGN={rst_be:.4f}, PortScan={rst_ps:.4f}

---

## 4. Highly Correlated Feature Pairs (|r| > 0.95) — to drop in Phase 3

**{n_high_corr} pairs** exceeded the 0.95 Pearson correlation threshold.
Full list: `reports/phase2_high_correlation_pairs.csv`

Top correlated pairs:
{hc_lines}

**Recommendation for Phase 3:** For each pair, retain the more interpretable feature
(prefer named rates over sub-flow duplicates) and drop the redundant counterpart.

---

## 5. Flag Analysis Key Observations

- **SYN Flag Count** is the single strongest PortScan indicator — nearly every PortScan flow
  carries at least one SYN (TCP connection initiation), while most BENIGN flows do not.
- **RST Flag Count** is elevated in PortScan flows because the scanner receives RST packets
  back from closed ports — a hallmark of a half-open (stealth) SYN scan.
- **ACK Flag Count** is relatively higher in BENIGN flows, reflecting established TCP sessions
  (data-transfer connections) which PortScan flows almost never reach.
- **FIN, PSH, URG** are largely absent in both classes, with slightly more variance in BENIGN
  (normal application data sessions generate FIN/PSH traffic).

---

## 6. Outputs

| File | Description |
|------|-------------|
| `reports/figures/class_distribution.png` | Class balance bar chart |
| `reports/figures/kde_top10_features.png` | KDE plots for top-10 discriminating features |
| `reports/figures/boxplots_rate_flags.png` | Box plots for rate + flag features by label |
| `reports/figures/portscan_port_frequency.png` | Top-30 PortScan destination ports |
| `reports/figures/correlation_heatmap.png` | Pearson correlation heatmap (top-20 by variance) |
| `reports/figures/tcp_flags_by_label.png` | TCP flag mean comparison grouped bar chart |
| `reports/phase2_mannwhitney_results.csv` | All features ranked by Mann-Whitney effect size |
| `reports/phase2_high_correlation_pairs.csv` | Pairs with |r| > 0.95 |
| `reports/phase2_statistical_profile.csv` | Full per-feature per-class statistical profile |
"""

with open("reports/phase2_eda_summary.md", "w", encoding="utf-8") as fh:
    fh.write(summary_md)
print("    Saved -> reports/phase2_eda_summary.md")

# ---------------------------------------------------------------------------
# Final summary
# ---------------------------------------------------------------------------
print("\n" + "=" * 60)
print("Phase 2 complete.  All outputs:")
outputs = [
    f"{FIG_DIR}/class_distribution.png",
    f"{FIG_DIR}/kde_top10_features.png",
    f"{FIG_DIR}/boxplots_rate_flags.png",
    f"{FIG_DIR}/portscan_port_frequency.png",
    f"{FIG_DIR}/correlation_heatmap.png",
    f"{FIG_DIR}/tcp_flags_by_label.png",
    "reports/phase2_mannwhitney_results.csv",
    "reports/phase2_high_correlation_pairs.csv",
    "reports/phase2_statistical_profile.csv",
    "reports/phase2_eda_summary.md",
]
for path in outputs:
    exists = "OK" if os.path.exists(path) else "!! MISSING"
    size = os.path.getsize(path) if os.path.exists(path) else 0
    print(f"  {exists}  {path}  ({size:,} bytes)")
print("=" * 60)
