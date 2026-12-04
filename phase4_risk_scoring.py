"""
Phase 4 — Pattern-Based Risk Scoring Engine
============================================
Assigns a transparent, statistics-driven Risk Score (0-100) to every flow
record using 5 rules derived from per-class statistical profiles.
"""

import os
import warnings
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

warnings.filterwarnings("ignore")

# ---------------------------------------------------------------------------
# 0. Paths
# ---------------------------------------------------------------------------
ENGINEERED_PATH   = "data/processed/features_engineered.parquet"
STAT_PROFILE_PATH = "reports/phase2_statistical_profile.csv"
OUTPUT_PARQUET    = "data/processed/scored_dataset.parquet"
FIGURES_DIR       = "reports/figures"
RULES_MD          = "reports/phase4_risk_scoring_rules.md"
REPORT_MD         = "reports/phase4_risk_scoring_report.md"

os.makedirs(FIGURES_DIR, exist_ok=True)

# ---------------------------------------------------------------------------
# 1. Load data
# ---------------------------------------------------------------------------
print("Loading features_engineered.parquet …")
df = pd.read_parquet(ENGINEERED_PATH)
print(f"  Shape: {df.shape}")
print(f"  Columns (sample): {list(df.columns[:8])}")

print("\nLoading phase2_statistical_profile.csv …")
stats = pd.read_csv(STAT_PROFILE_PATH, index_col="feature")

# ---------------------------------------------------------------------------
# 2. Pull Phase-2 thresholds for Flow Duration (Rule 1)
# ---------------------------------------------------------------------------
benign_fd_median   = stats.loc["Flow Duration", "benign_median"]    # 32186.5
portscan_fd_median = stats.loc["Flow Duration", "portscan_median"]  # 50.0

print(f"\nRule 1 — Flow Duration thresholds:")
print(f"  PortScan median  : {portscan_fd_median}")
print(f"  BENIGN median    : {benign_fd_median}")

# ---------------------------------------------------------------------------
# 3. Compute per-label group statistics for derived features (Rules 2-4)
# ---------------------------------------------------------------------------
benign_grp   = df[df["Label_Encoded"] == 0]
portscan_grp = df[df["Label_Encoded"] == 1]

def grp_stats(grp, col):
    """Return (median, p25, p75) for a column in a group."""
    return (
        grp[col].median(),
        grp[col].quantile(0.25),
        grp[col].quantile(0.75),
    )

syn_rst_b_med,   syn_rst_b_p25,   syn_rst_b_p75   = grp_stats(benign_grp,   "SYN_RST_Ratio")
syn_rst_ps_med,  syn_rst_ps_p25,  syn_rst_ps_p75  = grp_stats(portscan_grp, "SYN_RST_Ratio")

bpp_b_med,  bpp_b_p25,  bpp_b_p75  = grp_stats(benign_grp,   "Bytes_Per_Packet")
bpp_ps_med, bpp_ps_p25, bpp_ps_p75 = grp_stats(portscan_grp, "Bytes_Per_Packet")

pra_b_med,  pra_b_p25,  pra_b_p75  = grp_stats(benign_grp,   "Pkt_Rate_Asymmetry")
pra_ps_med, pra_ps_p25, pra_ps_p75 = grp_stats(portscan_grp, "Pkt_Rate_Asymmetry")

print("\nRule 2 — SYN_RST_Ratio thresholds:")
print(f"  BENIGN   median={syn_rst_b_med:.4f}  p25={syn_rst_b_p25:.4f}  p75={syn_rst_b_p75:.4f}")
print(f"  PortScan median={syn_rst_ps_med:.4f}  p25={syn_rst_ps_p25:.4f}  p75={syn_rst_ps_p75:.4f}")

print("\nRule 3 — Bytes_Per_Packet thresholds:")
print(f"  BENIGN   median={bpp_b_med:.4f}  p25={bpp_b_p25:.4f}  p75={bpp_b_p75:.4f}")
print(f"  PortScan median={bpp_ps_med:.4f}  p25={bpp_ps_p25:.4f}  p75={bpp_ps_p75:.4f}")

print("\nRule 4 — Pkt_Rate_Asymmetry thresholds:")
print(f"  BENIGN   median={pra_b_med:.4f}  p25={pra_b_p25:.4f}  p75={pra_b_p75:.4f}")
print(f"  PortScan median={pra_ps_med:.4f}  p25={pra_ps_p25:.4f}  p75={pra_ps_p75:.4f}")

# ---------------------------------------------------------------------------
# 4. Scoring rules (vectorised)
# ---------------------------------------------------------------------------

def score_inverse_linear(values, low_thresh, high_thresh):
    """
    Inverse linear: lower value → higher score.
    score = 20 * (1 - (val - low) / (high - low)), clipped to [0, 20].
    """
    if high_thresh == low_thresh:
        return np.where(values <= low_thresh, 20.0, 0.0).astype(float)
    raw = 20.0 * (1.0 - (values - low_thresh) / (high_thresh - low_thresh))
    return np.clip(raw, 0.0, 20.0)


def score_forward_linear(values, low_thresh, high_thresh):
    """
    Forward linear: higher value → higher score.
    score = 20 * (val - low) / (high - low), clipped to [0, 20].
    """
    if high_thresh == low_thresh:
        return np.where(values >= high_thresh, 20.0, 0.0).astype(float)
    raw = 20.0 * (values - low_thresh) / (high_thresh - low_thresh)
    return np.clip(raw, 0.0, 20.0)


# --- Rule 1: Flow Duration (inverse — shorter = riskier) ---
# low_thresh = PortScan median (scores 20), high_thresh = BENIGN median (scores 0)
df["Score_Rule1"] = score_inverse_linear(
    df["Flow Duration"], portscan_fd_median, benign_fd_median
)

# --- Rule 2: SYN_RST_Ratio (forward — higher = riskier) ---
# low_thresh = BENIGN median (scores 0), high_thresh = PortScan p75 (scores 20)
df["Score_Rule2"] = score_forward_linear(
    df["SYN_RST_Ratio"], syn_rst_b_med, syn_rst_ps_p75
)

# --- Rule 3: Bytes_Per_Packet (inverse — smaller = riskier) ---
# low_thresh = PortScan p25 (scores 20), high_thresh = BENIGN median (scores 0)
df["Score_Rule3"] = score_inverse_linear(
    df["Bytes_Per_Packet"], bpp_ps_p25, bpp_b_med
)

# --- Rule 4: Pkt_Rate_Asymmetry (forward — higher = riskier) ---
# low_thresh = BENIGN median (scores 0), high_thresh = PortScan p75 (scores 20)
df["Score_Rule4"] = score_forward_linear(
    df["Pkt_Rate_Asymmetry"], pra_b_med, pra_ps_p75
)

# --- Rule 5: Short_Flow_Flag (binary) ---
df["Score_Rule5"] = np.where(df["Short_Flow_Flag"] == 1, 20.0, 0.0)

# ---------------------------------------------------------------------------
# 5. Total Risk Score and Risk Level
# ---------------------------------------------------------------------------
df["Risk_Score"] = (
    df["Score_Rule1"] + df["Score_Rule2"] + df["Score_Rule3"] +
    df["Score_Rule4"] + df["Score_Rule5"]
).round().astype(int).clip(0, 100)

def assign_level(score):
    if score < 25:
        return "Low"
    elif score < 50:
        return "Medium"
    elif score < 75:
        return "High"
    else:
        return "Critical"

df["Risk_Level"] = df["Risk_Score"].apply(assign_level)

print("\nRisk Score summary:")
print(df.groupby("Label_Encoded")["Risk_Score"].describe().round(2))
print("\nRisk Level distribution:")
print(df["Risk_Level"].value_counts())

# ---------------------------------------------------------------------------
# 6. Save scored dataset
# ---------------------------------------------------------------------------
df.to_parquet(OUTPUT_PARQUET, index=False)
print(f"\nSaved: {OUTPUT_PARQUET}  shape={df.shape}")

# ---------------------------------------------------------------------------
# 7. Figures
# ---------------------------------------------------------------------------

# --- 7a. Risk Score Distribution (histogram overlay BENIGN vs PortScan) ---
fig, ax = plt.subplots(figsize=(9, 5))
benign_scores   = df.loc[df["Label_Encoded"] == 0, "Risk_Score"]
portscan_scores = df.loc[df["Label_Encoded"] == 1, "Risk_Score"]
bins = np.arange(0, 105, 5)
ax.hist(benign_scores,   bins=bins, alpha=0.6, color="#2196F3", label="BENIGN",   edgecolor="white")
ax.hist(portscan_scores, bins=bins, alpha=0.6, color="#F44336", label="PortScan", edgecolor="white")
ax.set_xlabel("Risk Score", fontsize=12)
ax.set_ylabel("Count", fontsize=12)
ax.set_title("Risk Score Distribution: BENIGN vs PortScan", fontsize=14)
ax.legend(fontsize=11)
ax.set_xlim(0, 100)
plt.tight_layout()
fig.savefig(f"{FIGURES_DIR}/risk_score_distribution.png", dpi=120)
plt.close(fig)
print(f"Saved: {FIGURES_DIR}/risk_score_distribution.png")

# --- 7b. Risk Level Breakdown Pie ---
level_order  = ["Low", "Medium", "High", "Critical"]
level_colors = ["#4CAF50", "#FFC107", "#FF9800", "#F44336"]
level_counts = df["Risk_Level"].value_counts().reindex(level_order, fill_value=0)

fig, ax = plt.subplots(figsize=(7, 7))
wedges, texts, autotexts = ax.pie(
    level_counts,
    labels=level_counts.index,
    autopct="%1.1f%%",
    colors=level_colors,
    startangle=140,
    wedgeprops={"edgecolor": "white", "linewidth": 1.5},
)
for t in autotexts:
    t.set_fontsize(11)
ax.set_title("Risk Level Distribution (Full Dataset)", fontsize=14)
plt.tight_layout()
fig.savefig(f"{FIGURES_DIR}/risk_level_breakdown_pie.png", dpi=120)
plt.close(fig)
print(f"Saved: {FIGURES_DIR}/risk_level_breakdown_pie.png")

# --- 7c. Top 20 Highest-Risk Destination Ports (PortScan flows only) ---
# Destination Port is retained in features_engineered (confirmed from phase3 report)
ps_df = df[df["Label_Encoded"] == 1].copy()
if "Destination Port" in ps_df.columns:
    port_col = "Destination Port"
else:
    # Fallback: reload from clean_dataset
    print("  'Destination Port' not found in engineered data — merging from clean_dataset.parquet")
    clean = pd.read_parquet("data/processed/clean_dataset.parquet")[["Destination Port"]]
    ps_df = ps_df.join(clean, how="left")
    port_col = "Destination Port"

top20_ports = (
    ps_df.groupby(port_col)["Risk_Score"]
    .mean()
    .sort_values(ascending=False)
    .head(20)
    .reset_index()
)

fig, ax = plt.subplots(figsize=(11, 6))
bars = ax.barh(
    top20_ports[port_col].astype(str)[::-1],
    top20_ports["Risk_Score"][::-1],
    color="#F44336",
    edgecolor="white",
)
ax.set_xlabel("Mean Risk Score", fontsize=12)
ax.set_ylabel("Destination Port", fontsize=12)
ax.set_title("Top 20 Destination Ports by Mean Risk Score (PortScan Flows)", fontsize=13)
ax.set_xlim(0, 100)
for bar in bars:
    w = bar.get_width()
    ax.text(w + 0.5, bar.get_y() + bar.get_height() / 2,
            f"{w:.1f}", va="center", ha="left", fontsize=9)
plt.tight_layout()
fig.savefig(f"{FIGURES_DIR}/top20_high_risk_ports.png", dpi=120)
plt.close(fig)
print(f"Saved: {FIGURES_DIR}/top20_high_risk_ports.png")

# --- 7d. Risk Score vs Features (1×5 subplots) ---
rule_features = [
    ("Flow Duration",      "Rule 1"),
    ("SYN_RST_Ratio",      "Rule 2"),
    ("Bytes_Per_Packet",   "Rule 3"),
    ("Pkt_Rate_Asymmetry", "Rule 4"),
    ("Short_Flow_Flag",    "Rule 5"),
]
fig, axes = plt.subplots(1, 5, figsize=(22, 5))
label_colors = {0: "#2196F3", 1: "#F44336"}

for ax, (feat, rule_name) in zip(axes, rule_features):
    for lbl, lname, col in [(0, "BENIGN", "#2196F3"), (1, "PortScan", "#F44336")]:
        sub = df[df["Label_Encoded"] == lbl]
        ax.scatter(
            sub[feat].clip(
                sub[feat].quantile(0.01),
                sub[feat].quantile(0.99)
            ),
            sub["Risk_Score"],
            alpha=0.15, s=5, color=col, label=lname,
        )
    ax.set_xlabel(feat, fontsize=9)
    ax.set_ylabel("Risk Score" if ax == axes[0] else "", fontsize=9)
    ax.set_title(rule_name, fontsize=11)
    ax.set_ylim(0, 100)

axes[0].legend(fontsize=8, markerscale=3)
fig.suptitle("Risk Score vs Rule Features", fontsize=14, y=1.02)
plt.tight_layout()
fig.savefig(f"{FIGURES_DIR}/risk_score_vs_features.png", dpi=120, bbox_inches="tight")
plt.close(fig)
print(f"Saved: {FIGURES_DIR}/risk_score_vs_features.png")

# ---------------------------------------------------------------------------
# 8. Collect statistics for reports
# ---------------------------------------------------------------------------
score_stats = df.groupby("Label_Encoded")["Risk_Score"].agg(["mean", "median", "std"]).round(2)
score_stats.index = score_stats.index.map({0: "BENIGN", 1: "PortScan"})

# Risk level by label crosstab
crosstab = pd.crosstab(df["Risk_Level"], df["Label_Encoded"].map({0: "BENIGN", 1: "PortScan"}))
crosstab = crosstab.reindex(level_order, fill_value=0)

# % of PortScan that is High or Critical
ps_total  = (df["Label_Encoded"] == 1).sum()
ps_hi_cr  = df[(df["Label_Encoded"] == 1) & (df["Risk_Level"].isin(["High", "Critical"]))].shape[0]
pct_hi_cr = round(100.0 * ps_hi_cr / ps_total, 1) if ps_total > 0 else 0.0

# Top 10 highest-risk destination ports
if "Destination Port" in df.columns:
    top10_ports = (
        df[df["Label_Encoded"] == 1]
        .groupby("Destination Port")["Risk_Score"]
        .agg(["mean", "count"])
        .sort_values("mean", ascending=False)
        .head(10)
        .round(2)
    )
else:
    top10_ports = pd.DataFrame(columns=["mean", "count"])

print("\nScore stats per label:")
print(score_stats)
print(f"\nPortScan flows scoring High/Critical: {ps_hi_cr}/{ps_total} ({pct_hi_cr}%)")

# ---------------------------------------------------------------------------
# 9. Write phase4_risk_scoring_rules.md
# ---------------------------------------------------------------------------
rules_text = f"""# Phase 4 — Risk Scoring Rules

Each rule contributes 0–20 points. The five rules are summed to produce
a **Risk Score (0–100)** for every flow record.

---

## Rule 1 — Flow Duration

**Feature:** `Flow Duration` (microseconds)

**Thresholds (from Phase 2 statistical profile):**
- Low threshold (max risk): PortScan group median = **{portscan_fd_median:,.1f} µs**
- High threshold (zero risk): BENIGN group median = **{benign_fd_median:,.1f} µs**

**Scoring formula:**
`score = 20 × (1 − (value − {portscan_fd_median:,.1f}) / ({benign_fd_median:,.1f} − {portscan_fd_median:,.1f}))`, clipped to [0, 20].

Flows at or below the PortScan median receive 20 points.
Flows at or above the BENIGN median receive 0 points.
Values between are interpolated linearly.

**Cybersecurity meaning:**
PortScan flows are extremely brief — typical scan probes complete in microseconds
because the scanner sends a SYN packet and immediately moves on after receiving
(or not receiving) a SYN-ACK. Legitimate connections take orders of magnitude
longer to establish, transfer data, and tear down. Very short duration is therefore
a strong indicator of scan activity.

---

## Rule 2 — SYN_RST_Ratio

**Feature:** `SYN_RST_Ratio` = `Fwd PSH Flags` / (`RST Flag Count` + 1)
*(Note: `Fwd PSH Flags` is used as the SYN proxy because `SYN Flag Count`
was dropped as a perfect duplicate; see Phase 3 substitution notes.)*

**Thresholds (computed from engineered dataset per-label groups):**
- Low threshold (zero risk): BENIGN group median = **{syn_rst_b_med:.4f}**
- High threshold (max risk): PortScan group 75th percentile = **{syn_rst_ps_p75:.4f}**

**Scoring formula:**
`score = 20 × (value − {syn_rst_b_med:.4f}) / ({syn_rst_ps_p75:.4f} − {syn_rst_b_med:.4f})`, clipped to [0, 20].

Flows at or below the BENIGN median receive 0 points.
Flows at or above the PortScan p75 receive 20 points.

**Cybersecurity meaning:**
SYN-heavy flows with few RST responses indicate the scanner is sending many
SYN probes without completing the TCP handshake. A high SYN/RST ratio
is a hallmark of SYN scan techniques where open ports respond with SYN-ACK
(and no RST is generated locally) while the scanner rapidly probes many ports.

---

## Rule 3 — Bytes_Per_Packet

**Feature:** `Bytes_Per_Packet` = (Fwd bytes + Bwd bytes) / (Fwd packets + Bwd packets + 1)

**Thresholds (computed from engineered dataset per-label groups):**
- Low threshold (max risk): PortScan group 25th percentile = **{bpp_ps_p25:.4f}** bytes/packet
- High threshold (zero risk): BENIGN group median = **{bpp_b_med:.4f}** bytes/packet

**Scoring formula:**
`score = 20 × (1 − (value − {bpp_ps_p25:.4f}) / ({bpp_b_med:.4f} − {bpp_ps_p25:.4f}))`, clipped to [0, 20].

Flows at or below the PortScan p25 receive 20 points.
Flows at or above the BENIGN median receive 0 points.

**Cybersecurity meaning:**
Port scan probes carry near-zero payload — a SYN packet contains only TCP
headers with no application data. Legitimate traffic carries much larger
payloads per packet (HTTP responses, file transfers, DNS answers). Very low
bytes-per-packet is therefore a strong scan indicator.

---

## Rule 4 — Pkt_Rate_Asymmetry

**Feature:** `Pkt_Rate_Asymmetry` = `Fwd Packets/s` − `Bwd Packets/s`

**Thresholds (computed from engineered dataset per-label groups):**
- Low threshold (zero risk): BENIGN group median = **{pra_b_med:.4f}** pkts/s
- High threshold (max risk): PortScan group 75th percentile = **{pra_ps_p75:.4f}** pkts/s

**Scoring formula:**
`score = 20 × (value − {pra_b_med:.4f}) / ({pra_ps_p75:.4f} − {pra_b_med:.4f})`, clipped to [0, 20].

Flows at or below the BENIGN median receive 0 points.
Flows at or above the PortScan p75 receive 20 points.

**Cybersecurity meaning:**
A port scanner sends far more packets than it receives: it sprays probes to
many ports/hosts but most probes either receive a brief reply or none at all.
Large positive packet rate asymmetry (many more packets sent than received)
indicates unidirectional scan behaviour rather than the balanced bidirectional
pattern of normal client–server communication.

---

## Rule 5 — Short_Flow_Flag

**Feature:** `Short_Flow_Flag` (binary: 1 if `Flow Duration` < 1,000 µs, else 0)

**Scoring formula:** If `Short_Flow_Flag == 1` → **20 points**; otherwise **0 points**.

**Cybersecurity meaning:**
Flows completing in under 1 millisecond represent sub-millisecond network
interactions — essentially the round-trip time for a single unanswered probe
packet. These micro-duration flows are characteristic of TCP port scans where
the scanner fires a SYN, waits for the RST/SYN-ACK response (or timeout), and
immediately moves on. Almost all legitimate application sessions last orders of
magnitude longer.

---

## Risk Level Thresholds

| Risk Score | Risk Level |
|---|---|
| 0 – 24 | Low |
| 25 – 49 | Medium |
| 50 – 74 | High |
| 75 – 100 | Critical |
"""

with open(RULES_MD, "w", encoding="utf-8") as f:
    f.write(rules_text)
print(f"Saved: {RULES_MD}")

# ---------------------------------------------------------------------------
# 10. Write phase4_risk_scoring_report.md
# ---------------------------------------------------------------------------
# Build risk level breakdown table
level_total = df["Risk_Level"].value_counts().reindex(level_order, fill_value=0)
benign_total   = (df["Label_Encoded"] == 0).sum()

report_lines = [
    "# Phase 4 — Risk Scoring Report\n",
    "**Input dataset:** `data/processed/features_engineered.parquet`  ",
    f"**Rows scored:** {len(df):,}  ",
    f"**Output dataset:** `data/processed/scored_dataset.parquet`\n",
    "---\n",
    "## 1. Risk Score Distribution Statistics\n",
    "| Label | Mean | Median | Std |",
    "|---|---|---|---|",
]
for lbl in ["BENIGN", "PortScan"]:
    row = score_stats.loc[lbl]
    report_lines.append(f"| {lbl} | {row['mean']:.2f} | {row['median']:.2f} | {row['std']:.2f} |")

report_lines += [
    "\n---\n",
    "## 2. Risk Level Breakdown\n",
    "| Risk Level | BENIGN count | BENIGN % | PortScan count | PortScan % | Total |",
    "|---|---|---|---|---|---|",
]
for lvl in level_order:
    b_cnt  = crosstab.loc[lvl, "BENIGN"]   if "BENIGN"   in crosstab.columns else 0
    ps_cnt = crosstab.loc[lvl, "PortScan"] if "PortScan" in crosstab.columns else 0
    b_pct  = round(100.0 * b_cnt  / benign_total, 1) if benign_total > 0 else 0.0
    ps_pct = round(100.0 * ps_cnt / ps_total,     1) if ps_total     > 0 else 0.0
    report_lines.append(f"| {lvl} | {b_cnt:,} | {b_pct}% | {ps_cnt:,} | {ps_pct}% | {b_cnt + ps_cnt:,} |")

# Build crosstab markdown manually (no tabulate dependency)
def _crosstab_md(ct):
    cols = list(ct.columns)
    header = "| Risk Level | " + " | ".join(cols) + " |"
    sep    = "|---|" + "|".join(["---"] * len(cols)) + "|"
    rows   = [header, sep]
    for idx in ct.index:
        vals = " | ".join(str(ct.loc[idx, c]) for c in cols)
        rows.append(f"| {idx} | {vals} |")
    return "\n".join(rows)

report_lines += [
    "\n---\n",
    "## 3. Validation — Cross-tabulation Risk Level vs True Label\n",
    _crosstab_md(crosstab),
    "",
    f"**{pct_hi_cr}% of PortScan flows score High or Critical** ({ps_hi_cr:,} of {ps_total:,}).",
    "\n---\n",
    "## 4. Top 10 Highest-Risk Destination Ports (PortScan Flows)\n",
    "| Rank | Destination Port | Mean Risk Score | Flow Count |",
    "|---|---|---|---|",
]
for rank, (port, row) in enumerate(top10_ports.iterrows(), 1):
    report_lines.append(f"| {rank} | {port} | {row['mean']:.2f} | {int(row['count']):,} |")

report_lines += [
    "\n---\n",
    "## 5. Output Files\n",
    "| File | Description |",
    "|---|---|",
    "| `data/processed/scored_dataset.parquet` | Full dataset with Risk_Score and Risk_Level |",
    "| `reports/figures/risk_score_distribution.png` | Histogram overlay BENIGN vs PortScan |",
    "| `reports/figures/risk_level_breakdown_pie.png` | Pie chart of Risk_Level distribution |",
    "| `reports/figures/top20_high_risk_ports.png` | Top 20 dest ports by mean risk score |",
    "| `reports/figures/risk_score_vs_features.png` | 1×5 scatter: Risk Score vs rule features |",
    "| `reports/phase4_risk_scoring_rules.md` | Rule documentation |",
    "| `reports/phase4_risk_scoring_report.md` | This report |",
]

with open(REPORT_MD, "w", encoding="utf-8") as f:
    f.write("\n".join(report_lines) + "\n")
print(f"Saved: {REPORT_MD}")

print("\n=== Phase 4 complete ===")
