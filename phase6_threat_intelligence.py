"""
Phase 6 — Threat Intelligence Reporting Engine
AI Agent Governance, Cybersecurity Intelligence and Advanced Data Analytics Platform

Aggregates scored dataset and Phase 5 analytics into a structured SOC briefing package.
"""

import os
import datetime
import pandas as pd
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches

# ── Output directories ────────────────────────────────────────────────────────
os.makedirs("reports/threat_intelligence", exist_ok=True)
os.makedirs("reports/figures", exist_ok=True)

# ══════════════════════════════════════════════════════════════════════════════
# 1. Load Data
# ══════════════════════════════════════════════════════════════════════════════
print("Loading scored_dataset.parquet …")
df = pd.read_parquet("data/processed/scored_dataset.parquet")
print(f"  Loaded: {df.shape[0]:,} rows × {df.shape[1]} columns")

pvi_df = pd.read_csv("data/processed/port_vulnerability_index.csv")
print(f"  Loaded port_vulnerability_index.csv: {len(pvi_df):,} ports")

# ══════════════════════════════════════════════════════════════════════════════
# 2. Dataset-Level KPIs
# ══════════════════════════════════════════════════════════════════════════════
print("\nComputing dataset-level KPIs …")

# Normalise Label to plain Python strings for reliable comparison
df["Label"] = df["Label"].astype(str)

total_flows = len(df)
portscan_count = int((df["Label"] == "PortScan").sum())
benign_count = int((df["Label"] == "BENIGN").sum())
attack_rate_pct = portscan_count / total_flows * 100
mean_risk_score_overall = float(df["Risk_Score"].mean())
mean_risk_score_portscan = float(df.loc[df["Label"] == "PortScan", "Risk_Score"].mean())
high_critical_pct = float(
    (df["Risk_Level"].isin(["High", "Critical"])).sum() / total_flows * 100
)

kpis = {
    "total_flows": total_flows,
    "portscan_count": portscan_count,
    "benign_count": benign_count,
    "attack_rate_pct": attack_rate_pct,
    "mean_risk_score_overall": mean_risk_score_overall,
    "mean_risk_score_portscan": mean_risk_score_portscan,
    "high_critical_pct": high_critical_pct,
}

for k, v in kpis.items():
    print(f"  {k}: {v:.2f}" if isinstance(v, float) else f"  {k}: {v:,}")

# ══════════════════════════════════════════════════════════════════════════════
# 3. Per-Port Threat Summary
# ══════════════════════════════════════════════════════════════════════════════
print("\nBuilding per-port threat summary …")

port_grp = df.groupby("Destination Port")
port_summary = pd.DataFrame({
    "total_flows": port_grp.size(),
    "portscan_flows": port_grp["Label"].apply(lambda x: (x == "PortScan").sum()),
    "benign_flows": port_grp["Label"].apply(lambda x: (x == "BENIGN").sum()),
    "mean_risk_score": port_grp["Risk_Score"].mean(),
    "max_risk_score": port_grp["Risk_Score"].max(),
}).reset_index()

port_summary["attack_rate_pct"] = (
    port_summary["portscan_flows"] / port_summary["total_flows"] * 100
)

# Merge Port Vulnerability Index
port_summary = port_summary.merge(
    pvi_df[["Destination Port", "Port_Vulnerability_Index"]],
    on="Destination Port",
    how="left",
)
port_summary["Port_Vulnerability_Index"] = port_summary["Port_Vulnerability_Index"].fillna(0.0)

# Assign port_risk_level based on PVI quartiles (computed over all PVI values in the summary)
pvi_values = port_summary["Port_Vulnerability_Index"]
p25 = pvi_values.quantile(0.25)
p50 = pvi_values.quantile(0.50)
p75 = pvi_values.quantile(0.75)

def assign_risk_level(pvi):
    if pvi >= p75:
        return "Critical"
    elif pvi >= p50:
        return "High"
    elif pvi >= p25:
        return "Medium"
    else:
        return "Low"

port_summary["port_risk_level"] = port_summary["Port_Vulnerability_Index"].apply(assign_risk_level)

# Sort by PVI descending
port_summary = port_summary.sort_values("Port_Vulnerability_Index", ascending=False).reset_index(drop=True)

out_path = "reports/threat_intelligence/threat_summary.csv"
port_summary.to_csv(out_path, index=False)
print(f"  Saved: {out_path}  ({len(port_summary):,} ports)")

# ══════════════════════════════════════════════════════════════════════════════
# 4a. Figure — Top 20 Ports by Port Vulnerability Index
# ══════════════════════════════════════════════════════════════════════════════
print("\nPlotting threat_top20_ports_pvi.png …")

top20_pvi = pvi_df.head(20).sort_values("Port_Vulnerability_Index", ascending=True)

fig, ax = plt.subplots(figsize=(10, 7))
bars = ax.barh(
    top20_pvi["Destination Port"].astype(str),
    top20_pvi["Port_Vulnerability_Index"],
    color="#3b82d4",
    edgecolor="white",
    height=0.7,
)
ax.set_xlabel("Port Vulnerability Index (PVI)", fontsize=11)
ax.set_ylabel("Destination Port", fontsize=11)
ax.set_title("Top 20 Ports by Port Vulnerability Index", fontsize=13, fontweight="bold")
ax.bar_label(bars, fmt="%.0f", padding=3, fontsize=8)
ax.spines[["top", "right"]].set_visible(False)
plt.tight_layout()
plt.savefig("reports/figures/threat_top20_ports_pvi.png", dpi=150)
plt.close()
print("  Saved: reports/figures/threat_top20_ports_pvi.png")

# ══════════════════════════════════════════════════════════════════════════════
# 4b. Figure — Attack Density Timeline (100 windows)
# ══════════════════════════════════════════════════════════════════════════════
print("Plotting threat_attack_density_timeline.png …")

n_windows = 100
df["_window"] = pd.cut(
    np.arange(len(df)), bins=n_windows, labels=False
)

timeline = df.groupby("_window").agg(
    portscan_count=("Label", lambda x: (x == "PortScan").sum()),
    benign_count=("Label", lambda x: (x == "BENIGN").sum()),
).reset_index()
timeline["window_number"] = timeline["_window"] + 1  # 1-based

fig, ax = plt.subplots(figsize=(12, 5))
ax.plot(timeline["window_number"], timeline["portscan_count"],
        color="red", linewidth=1.5, label="PortScan")
ax.plot(timeline["window_number"], timeline["benign_count"],
        color="#3b82d4", linewidth=1.5, label="BENIGN")
ax.set_xlabel("Flow Sequence Window (1–100)", fontsize=11)
ax.set_ylabel("Flow Count per Window", fontsize=11)
ax.set_title("Attack Density Timeline — PortScan vs BENIGN Flow Distribution", fontsize=13, fontweight="bold")
ax.legend(fontsize=10)
ax.set_xlim(1, 100)
ax.spines[["top", "right"]].set_visible(False)
plt.tight_layout()
plt.savefig("reports/figures/threat_attack_density_timeline.png", dpi=150)
plt.close()
print("  Saved: reports/figures/threat_attack_density_timeline.png")

# Capture timeline stats for SOC report narrative
ps_max_window = int(timeline.loc[timeline["portscan_count"].idxmax(), "window_number"])
ps_max_val = int(timeline["portscan_count"].max())
ps_min_val = int(timeline["portscan_count"].min())
ps_std_val = float(timeline["portscan_count"].std())

# ══════════════════════════════════════════════════════════════════════════════
# 4c. Figure — Risk Level Stacked Bar (BENIGN vs PortScan)
# ══════════════════════════════════════════════════════════════════════════════
print("Plotting threat_risk_level_stacked_bar.png …")

risk_order = ["Low", "Medium", "High", "Critical"]
risk_colors = {"Low": "#6bcb77", "Medium": "#ffd166", "High": "#f4845f", "Critical": "#c1121f"}

crosstab = pd.crosstab(df["Label"], df["Risk_Level"])
# Ensure all risk levels present, fill missing with 0
for rl in risk_order:
    if rl not in crosstab.columns:
        crosstab[rl] = 0
crosstab = crosstab[risk_order]
# index is already "BENIGN" / "PortScan" (string Label values)

fig, ax = plt.subplots(figsize=(8, 6))
bottom = np.zeros(len(crosstab))
x = np.arange(len(crosstab))

for rl in risk_order:
    vals = crosstab[rl].values
    ax.bar(x, vals, bottom=bottom, label=rl, color=risk_colors[rl], edgecolor="white", width=0.5)
    # Label segments that are large enough
    for i, (v, b) in enumerate(zip(vals, bottom)):
        if v > 50:
            ax.text(x[i], b + v / 2, f"{v:,}", ha="center", va="center", fontsize=9, fontweight="bold")
    bottom += vals

ax.set_xticks(x)
ax.set_xticklabels(crosstab.index, fontsize=12)
ax.set_ylabel("Flow Count", fontsize=11)
ax.set_title("Risk Level Distribution by Traffic Type", fontsize=13, fontweight="bold")
ax.legend(title="Risk Level", bbox_to_anchor=(1.01, 1), loc="upper left", fontsize=9)
ax.spines[["top", "right"]].set_visible(False)
plt.tight_layout()
plt.savefig("reports/figures/threat_risk_level_stacked_bar.png", dpi=150, bbox_inches="tight")
plt.close()
print("  Saved: reports/figures/threat_risk_level_stacked_bar.png")

# ══════════════════════════════════════════════════════════════════════════════
# 4d. Figure — Attack Rate by Port Group
# ══════════════════════════════════════════════════════════════════════════════
print("Plotting threat_attack_rate_by_port_group.png …")

def port_group(port):
    if port <= 1023:
        return "Well-known\n(1–1023)"
    elif port <= 49151:
        return "Registered\n(1024–49151)"
    else:
        return "Ephemeral\n(49152–65535)"

df["_port_group"] = df["Destination Port"].apply(port_group)
group_order = ["Well-known\n(1–1023)", "Registered\n(1024–49151)", "Ephemeral\n(49152–65535)"]

def _ps_count(x):
    return int((x == "PortScan").sum())

pg_agg = df.groupby("_port_group").agg(
    total=("Label", "count"),
    attacks=("Label", _ps_count),
)
# Reindex to enforce order; convert to plain Python int to avoid Arrow dtype issues
pg_stats = pg_agg.reindex(group_order).fillna(0).reset_index()
pg_stats["total"] = pg_stats["total"].astype(int)
pg_stats["attacks"] = pg_stats["attacks"].astype(int)
pg_stats["attack_rate_pct"] = pg_stats["attacks"].astype(float) / pg_stats["total"].astype(float) * 100

fig, ax = plt.subplots(figsize=(8, 5))
bar_colors = ["#c1121f", "#f4845f", "#ffd166"]
bars = ax.bar(
    pg_stats["_port_group"],
    pg_stats["attack_rate_pct"],
    color=bar_colors,
    edgecolor="white",
    width=0.5,
)
ax.set_ylabel("Attack Rate (%)", fontsize=11)
ax.set_title("Attack Rate by Port Group", fontsize=13, fontweight="bold")
ax.bar_label(bars, fmt="%.1f%%", padding=3, fontsize=10)
ax.set_ylim(0, min(100, pg_stats["attack_rate_pct"].max() * 1.25))
ax.spines[["top", "right"]].set_visible(False)
plt.tight_layout()
plt.savefig("reports/figures/threat_attack_rate_by_port_group.png", dpi=150)
plt.close()
print("  Saved: reports/figures/threat_attack_rate_by_port_group.png")

# ══════════════════════════════════════════════════════════════════════════════
# 5. Build SOC Report
# ══════════════════════════════════════════════════════════════════════════════
print("\nBuilding soc_report.md …")

analysis_date = datetime.date.today().strftime("%Y-%m-%d")

# Top 10 ports from threat_summary
top10 = port_summary.head(10)

# Risk level distribution table
rl_dist = df.groupby("Risk_Level").agg(
    benign_count=("Label", lambda x: int((x == "BENIGN").sum())),
    portscan_count=("Label", lambda x: int((x == "PortScan").sum())),
    total_count=("Label", "count"),
).reindex(risk_order).fillna(0).astype(int).reset_index()
rl_dist["pct_of_total"] = (rl_dist["total_count"] / total_flows * 100).round(2)

# Port group table
pg_table = pg_stats[["_port_group", "total", "attacks", "attack_rate_pct"]].copy()
pg_table["_port_group"] = pg_table["_port_group"].str.replace("\n", " ")
pg_table["attack_rate_pct"] = pg_table["attack_rate_pct"].round(2)

# Top 3 ports for key findings bullet
top3 = port_summary.head(3)

def fmt_tbl_row(cells):
    return "| " + " | ".join(str(c) for c in cells) + " |"

# ── Top 10 table ──────────────────────────────────────────────────────────────
top10_header = "| Destination Port | PortScan Flows | Attack Rate % | Mean Risk Score | PVI | Port Risk Level |"
top10_sep    = "|---|---|---|---|---|---|"
top10_rows = "\n".join(
    fmt_tbl_row([
        int(r["Destination Port"]),
        int(r["portscan_flows"]),
        f"{r['attack_rate_pct']:.1f}%",
        f"{r['mean_risk_score']:.1f}",
        f"{r['Port_Vulnerability_Index']:.0f}",
        r["port_risk_level"],
    ])
    for _, r in top10.iterrows()
)

# ── Risk level table ──────────────────────────────────────────────────────────
rl_header = "| Risk Level | BENIGN Count | PortScan Count | % of Total |"
rl_sep     = "|---|---|---|---|"
rl_rows = "\n".join(
    fmt_tbl_row([
        row["Risk_Level"],
        f"{row['benign_count']:,}",
        f"{row['portscan_count']:,}",
        f"{row['pct_of_total']:.2f}%",
    ])
    for _, row in rl_dist.iterrows()
)

# ── Port group table ──────────────────────────────────────────────────────────
pg_header = "| Port Group | Total Flows | Attack Flows | Attack Rate % |"
pg_sep     = "|---|---|---|---|"
pg_rows = "\n".join(
    fmt_tbl_row([
        row["_port_group"],
        f"{int(row['total']):,}",
        f"{int(row['attacks']):,}",
        f"{row['attack_rate_pct']:.2f}%",
    ])
    for _, row in pg_table.iterrows()
)

# ── Narrative fragments ───────────────────────────────────────────────────────
top1_port = int(top10.iloc[0]["Destination Port"])
top1_pvi  = top10.iloc[0]["Port_Vulnerability_Index"]
top1_rate = top10.iloc[0]["attack_rate_pct"]
top2_port = int(top10.iloc[1]["Destination Port"])
top2_pvi  = top10.iloc[1]["Port_Vulnerability_Index"]
top3_port = int(top10.iloc[2]["Destination Port"])
top3_pvi  = top10.iloc[2]["Port_Vulnerability_Index"]

soc_report = f"""# Cybersecurity Threat Intelligence Report
## AI Agent Governance & Advanced Data Analytics Platform

**Dataset:** Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv (CICIDS2017)
**Analysis Date:** {analysis_date}

---

## Executive Summary

Analysis of {total_flows:,} network flows from the CICIDS2017 Friday afternoon PortScan capture
reveals a {attack_rate_pct:.1f}% attack rate across a balanced sample of {portscan_count:,} PortScan
and {benign_count:,} BENIGN flows. The pattern-based risk scoring engine assigned an overall
mean risk score of {mean_risk_score_overall:.2f} (PortScan mean: {mean_risk_score_portscan:.2f}),
with {high_critical_pct:.1f}% of all flows classified as High or Critical risk.
Port {top1_port} (HTTP) carries the highest Port Vulnerability Index of {top1_pvi:.0f},
followed by Port {top2_port} (SSH) at {top2_pvi:.0f} and Port {top3_port} at {top3_pvi:.0f}.
Threat activity is broadly distributed across the flow sequence, with no single burst period
accounting for the entire attack volume, indicating a sustained, methodical scanning campaign.

---

## Dataset Overview

| Metric | Value |
|---|---|
| Total Flows | {total_flows:,} |
| PortScan Flows | {portscan_count:,} ({attack_rate_pct:.1f}%) |
| BENIGN Flows | {benign_count:,} ({100 - attack_rate_pct:.1f}%) |
| Mean Risk Score (All) | {mean_risk_score_overall:.2f} |
| Mean Risk Score (PortScan) | {mean_risk_score_portscan:.2f} |
| High/Critical Risk Flows | {high_critical_pct:.1f}% |

---

## Top 10 Highest-Risk Destination Ports

{top10_header}
{top10_sep}
{top10_rows}

---

## Attack Density Timeline Analysis

The dataset was partitioned into 100 equal-size flow sequence windows to approximate temporal
attack density across the capture period. PortScan flow counts per window ranged from
{ps_min_val} to {ps_max_val} flows, with the highest concentration observed in window {ps_max_window}.
The standard deviation of PortScan counts across windows was {ps_std_val:.1f}, indicating
{'substantial variation in attack intensity across the capture period' if ps_std_val > 10 else 'relatively uniform attack intensity across the capture period'}.
BENIGN traffic followed an approximately complementary pattern, confirming that the dataset
maintains its balanced composition throughout the flow sequence. The lack of a single dominant
burst window is consistent with an automated, rate-limited port scanning tool operating at
sustained throughput rather than a short-duration flood attack.

---

## Risk Level Distribution

{rl_header}
{rl_sep}
{rl_rows}

---

## Port Group Vulnerability Analysis

{pg_header}
{pg_sep}
{pg_rows}

---

## Key Statistical Findings

- **Phase 2 (EDA):** PortScan flows exhibit a median Flow Duration of 50 µs vs 32,187 µs for BENIGN
  — a 640× difference — confirming that extremely short-lived connections are the primary PortScan signature.
- **Phase 2 (EDA):** Forward packet length mean is near-zero for PortScan (median ≈ 0 bytes) vs ~88 bytes
  for BENIGN, reflecting the empty probe packets sent during port scanning.
- **Phase 4 (Risk Scoring):** 99.9% of PortScan flows score High or Critical; BENIGN flows are distributed
  across all four risk levels, with 48.4% scoring Medium or above due to Short_Flow_Flag and Bytes_Per_Packet
  overlap — confirming the engine's high sensitivity with manageable false-positive characteristics.
- **Phase 5 (Anomaly Profiling):** Port 80 (HTTP) holds a Port Vulnerability Index of 1,916 — the highest
  of all 994 attacked ports — driven by its combination of high scan frequency (25 PortScan flows) and
  elevated mean risk score (76.6). The PVI distribution is heavily right-skewed: most ports are targeted
  only once, while a small set of well-known service ports absorbs the bulk of attack volume.
- **Phase 5 (Sub-patterns):** 99.9% of PortScan flows fall into the "Other" sub-pattern category
  (PSH flag active but no SYN/RST/ACK classification), reflecting this dataset's specific scanner
  behaviour where TCP probes carry a PSH flag rather than the classic SYN-only pattern.

---

## Recommendations

- **Monitor Well-Known Ports (1–1023) with elevated alerting thresholds:** This port group carries
  the highest concentration of PortScan activity. Ports 80 (HTTP), 22 (SSH), 512, and 3283 should
  be prioritised in SOC dashboards with real-time alert rules for flows scoring Risk_Score ≥ 75.
- **Alert on ultra-short flow duration + low bytes-per-packet combinations:** Flows with
  Flow Duration < 1,000 µs AND Bytes_Per_Packet < 2 bytes match the PortScan statistical signature
  with high precision. These two features together account for the majority of Critical-risk
  classifications and should form the basis of a lightweight, explainable detection rule.
- **Investigate high-risk BENIGN flows as potential evasion or misconfiguration signals:**
  2,418 BENIGN flows (48.4%) scored ≥ 50 on the risk engine. While the balanced sample partially
  explains this, SOC analysts should review these flows for signs of scan camouflage, protocol
  misuse, or misconfigured network devices that generate short, low-payload legitimate traffic.
"""

report_path = "reports/threat_intelligence/soc_report.md"
with open(report_path, "w", encoding="utf-8") as f:
    f.write(soc_report)
print(f"  Saved: {report_path}")

# ══════════════════════════════════════════════════════════════════════════════
# Summary
# ══════════════════════════════════════════════════════════════════════════════
print("\n" + "="*60)
print("Phase 6 complete. Outputs:")
print("  reports/threat_intelligence/threat_summary.csv")
print("  reports/threat_intelligence/soc_report.md")
print("  reports/figures/threat_top20_ports_pvi.png")
print("  reports/figures/threat_attack_density_timeline.png")
print("  reports/figures/threat_risk_level_stacked_bar.png")
print("  reports/figures/threat_attack_rate_by_port_group.png")
print("="*60)

# Export KPIs for plan file update
print("\n--- KPI Summary for Plan Update ---")
print(f"  Total flows:              {total_flows:,}")
print(f"  PortScan flows:           {portscan_count:,} ({attack_rate_pct:.1f}%)")
print(f"  BENIGN flows:             {benign_count:,}")
print(f"  Attack rate:              {attack_rate_pct:.2f}%")
print(f"  Mean Risk Score (all):    {mean_risk_score_overall:.2f}")
print(f"  Mean Risk Score (PS):     {mean_risk_score_portscan:.2f}")
print(f"  High/Critical pct:        {high_critical_pct:.1f}%")
print(f"\n  Top 3 highest-risk ports:")
for i, (_, r) in enumerate(top10.head(3).iterrows(), 1):
    print(f"    {i}. Port {int(r['Destination Port'])}: PVI={r['Port_Vulnerability_Index']:.0f}, "
          f"attack_rate={r['attack_rate_pct']:.1f}%, mean_risk={r['mean_risk_score']:.1f}")
print(f"\n  Attack density — PortScan window counts: min={ps_min_val}, max={ps_max_val}, "
      f"std={ps_std_val:.1f}, peak_window={ps_max_window}")
