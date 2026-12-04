"""
Phase 3 â€” Data Preprocessing & Derived Feature Engineering
===========================================================
Loads clean_dataset.parquet, removes redundant/low-variance columns, engineers
6 analytical derived features, and saves the enriched dataset with a feature
metadata table and a preprocessing report.
"""

import pandas as pd
import numpy as np
from pathlib import Path

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------
DATA_DIR = Path("data/processed")
REPORTS_DIR = Path("reports")

INPUT_PARQUET = DATA_DIR / "clean_dataset.parquet"
CORR_PAIRS_CSV = REPORTS_DIR / "phase2_high_correlation_pairs.csv"

OUTPUT_PARQUET = DATA_DIR / "features_engineered.parquet"
METADATA_CSV = DATA_DIR / "feature_metadata.csv"
REPORT_MD = REPORTS_DIR / "phase3_preprocessing_report.md"

# ---------------------------------------------------------------------------
# 1. Load dataset
# ---------------------------------------------------------------------------
print("Loading clean_dataset.parquet â€¦")
df = pd.read_parquet(INPUT_PARQUET)
print(f"  Loaded: {df.shape[0]:,} rows x {df.shape[1]} columns")
initial_shape = df.shape

# ---------------------------------------------------------------------------
# 2. Drop high-correlation redundant columns
#    Strategy: keep feature_a, drop feature_b from each pair
# ---------------------------------------------------------------------------
print("\nDropping high-correlation redundant columns â€¦")
corr_pairs = pd.read_csv(CORR_PAIRS_CSV)

# Collect all feature_b names; only drop those that actually exist
cols_to_drop_corr = [
    col for col in corr_pairs["feature_b"].unique()
    if col in df.columns
]

# Safety: never drop a column that is also listed as feature_a (kept side)
kept_cols = set(corr_pairs["feature_a"].unique())
cols_to_drop_corr = [c for c in cols_to_drop_corr if c not in kept_cols]

df = df.drop(columns=cols_to_drop_corr)
print(f"  Dropped {len(cols_to_drop_corr)} correlated columns: {cols_to_drop_corr}")

# ---------------------------------------------------------------------------
# 3. Drop near-zero variance (constant) features
#    std == 0 means the column carries no information
# ---------------------------------------------------------------------------
print("\nChecking for constant (zero-variance) columns â€¦")
numeric_cols = df.select_dtypes(include=[np.number]).columns
zero_var_cols = [col for col in numeric_cols if df[col].std() == 0]

# Always preserve Label / Label_Encoded
zero_var_cols = [c for c in zero_var_cols if c not in ("Label", "Label_Encoded")]

df = df.drop(columns=zero_var_cols)
if zero_var_cols:
    print(f"  Dropped {len(zero_var_cols)} constant columns: {zero_var_cols}")
else:
    print("  No constant columns found.")

post_drop_shape = df.shape
print(f"  Shape after all drops: {post_drop_shape[0]:,} rows x {post_drop_shape[1]} columns")

# ---------------------------------------------------------------------------
# 4. Derive analytical features
#    Note: `SYN Flag Count` appears as feature_b in the pair
#    (Fwd PSH Flags, SYN Flag Count, r=1.0) so it was dropped above.
#    After dropping, `Fwd PSH Flags` is the surviving equivalent.
#    We use it in place of `SYN Flag Count` for SYN_RST_Ratio.
#    Similarly, `ECE Flag Count` is dropped; it is replaced by `RST Flag Count`
#    which is feature_a â€” still present â€” so RST is fine.
# ---------------------------------------------------------------------------
print("\nEngineering derived features â€¦")

# Resolve which column to use as the SYN proxy
syn_col = "SYN Flag Count" if "SYN Flag Count" in df.columns else "Fwd PSH Flags"
print(f"  SYN proxy column for SYN_RST_Ratio: '{syn_col}'")

# 4a. SYN_RST_Ratio â€” high in SYN scans
df["SYN_RST_Ratio"] = df[syn_col] / (df["RST Flag Count"] + 1)

# 4b. Fwd_Bwd_PktLen_Ratio â€” scan vs reply asymmetry
df["Fwd_Bwd_PktLen_Ratio"] = (
    df["Fwd Packet Length Mean"] / (df["Bwd Packet Length Mean"] + 1)
)

# 4c. Bytes_Per_Packet â€” small in PortScan (empty probes)
df["Bytes_Per_Packet"] = (
    (df["Total Length of Fwd Packets"] + df["Total Length of Bwd Packets"])
    / (df["Total Fwd Packets"] + df["Total Backward Packets"] + 1)
)

# 4d. Short_Flow_Flag â€” PortScans are very short (microseconds)
df["Short_Flow_Flag"] = (df["Flow Duration"] < 1000).astype(int)

# 4e. Flag_Diversity â€” number of distinct TCP flag columns with value > 0
flag_cols = [
    "FIN Flag Count", "SYN Flag Count", "RST Flag Count",
    "PSH Flag Count", "ACK Flag Count", "URG Flag Count",
    "CWE Flag Count", "ECE Flag Count",
]
# Only count flag cols that survived the drop step
existing_flag_cols = [c for c in flag_cols if c in df.columns]
print(f"  Flag_Diversity uses {len(existing_flag_cols)} flag columns: {existing_flag_cols}")
df["Flag_Diversity"] = (df[existing_flag_cols] > 0).sum(axis=1)

# 4f. Pkt_Rate_Asymmetry â€” scans send more than they receive
df["Pkt_Rate_Asymmetry"] = df["Fwd Packets/s"] - df["Bwd Packets/s"]

derived_features = [
    "SYN_RST_Ratio",
    "Fwd_Bwd_PktLen_Ratio",
    "Bytes_Per_Packet",
    "Short_Flow_Flag",
    "Flag_Diversity",
    "Pkt_Rate_Asymmetry",
]
print(f"  Added {len(derived_features)} derived features.")

# Compute value ranges for the report
derived_ranges = {}
for feat in derived_features:
    series = df[feat]
    derived_ranges[feat] = {
        "min": float(series.min()),
        "max": float(series.max()),
        "mean": float(series.mean()),
        "median": float(series.median()),
    }
    print(
        f"    {feat}: min={series.min():.4f}  max={series.max():.4f}"
        f"  mean={series.mean():.4f}  median={series.median():.4f}"
    )

# ---------------------------------------------------------------------------
# 5. Build feature metadata table
# ---------------------------------------------------------------------------
print("\nBuilding feature metadata table â€¦")

# Group assignments for all columns (after drops + derived)
# Groups: rate, flag, volume, IAT, connection, derived
GROUP_MAP = {
    # Volume / packet counts
    "Destination Port": "connection",
    "Flow Duration": "volume",
    "Total Fwd Packets": "volume",
    "Total Backward Packets": "volume",
    "Total Length of Fwd Packets": "volume",
    "Total Length of Bwd Packets": "volume",
    "Fwd Packet Length Max": "volume",
    "Fwd Packet Length Min": "volume",
    "Fwd Packet Length Mean": "volume",
    "Fwd Packet Length Std": "volume",
    "Bwd Packet Length Max": "volume",
    "Bwd Packet Length Min": "volume",
    "Bwd Packet Length Mean": "volume",
    "Bwd Packet Length Std": "volume",
    # Rate metrics
    "Flow Bytes/s": "rate",
    "Flow Packets/s": "rate",
    "Fwd Packets/s": "rate",
    "Bwd Packets/s": "rate",
    # IAT
    "Flow IAT Mean": "IAT",
    "Flow IAT Std": "IAT",
    "Flow IAT Max": "IAT",
    "Flow IAT Min": "IAT",
    "Fwd IAT Total": "IAT",
    "Fwd IAT Mean": "IAT",
    "Fwd IAT Std": "IAT",
    "Fwd IAT Max": "IAT",
    "Fwd IAT Min": "IAT",
    "Bwd IAT Total": "IAT",
    "Bwd IAT Mean": "IAT",
    "Bwd IAT Std": "IAT",
    "Bwd IAT Max": "IAT",
    "Bwd IAT Min": "IAT",
    # Flags
    "Fwd PSH Flags": "flag",
    "Bwd PSH Flags": "flag",
    "Fwd URG Flags": "flag",
    "Bwd URG Flags": "flag",
    "FIN Flag Count": "flag",
    "SYN Flag Count": "flag",
    "RST Flag Count": "flag",
    "PSH Flag Count": "flag",
    "ACK Flag Count": "flag",
    "URG Flag Count": "flag",
    "CWE Flag Count": "flag",
    "ECE Flag Count": "flag",
    # Volume / connection
    "Fwd Header Length": "connection",
    "Bwd Header Length": "connection",
    "Min Packet Length": "volume",
    "Max Packet Length": "volume",
    "Packet Length Mean": "volume",
    "Packet Length Std": "volume",
    "Packet Length Variance": "volume",
    "Down/Up Ratio": "connection",
    "Fwd Avg Bytes/Bulk": "volume",
    "Fwd Avg Packets/Bulk": "volume",
    "Fwd Avg Bulk Rate": "rate",
    "Bwd Avg Bytes/Bulk": "volume",
    "Bwd Avg Packets/Bulk": "volume",
    "Bwd Avg Bulk Rate": "rate",
    "Init_Win_bytes_forward": "connection",
    "Init_Win_bytes_backward": "connection",
    "act_data_pkt_fwd": "connection",
    "min_seg_size_forward": "connection",
    "Active Mean": "IAT",
    "Active Std": "IAT",
    "Active Max": "IAT",
    "Active Min": "IAT",
    "Idle Mean": "IAT",
    "Idle Std": "IAT",
    "Idle Max": "IAT",
    "Idle Min": "IAT",
    # Derived
    "SYN_RST_Ratio": "derived",
    "Fwd_Bwd_PktLen_Ratio": "derived",
    "Bytes_Per_Packet": "derived",
    "Short_Flow_Flag": "derived",
    "Flag_Diversity": "derived",
    "Pkt_Rate_Asymmetry": "derived",
}

DESCRIPTION_MAP = {
    "Destination Port": "TCP/UDP destination port number of the flow",
    "Flow Duration": "Duration of the flow in microseconds",
    "Total Fwd Packets": "Total number of packets in the forward direction",
    "Total Backward Packets": "Total number of packets in the backward direction",
    "Total Length of Fwd Packets": "Total byte length of forward packets",
    "Total Length of Bwd Packets": "Total byte length of backward packets",
    "Fwd Packet Length Max": "Maximum packet length in forward direction",
    "Fwd Packet Length Min": "Minimum packet length in forward direction",
    "Fwd Packet Length Mean": "Mean packet length in forward direction",
    "Fwd Packet Length Std": "Standard deviation of packet length in forward direction",
    "Bwd Packet Length Max": "Maximum packet length in backward direction",
    "Bwd Packet Length Min": "Minimum packet length in backward direction",
    "Bwd Packet Length Mean": "Mean packet length in backward direction",
    "Bwd Packet Length Std": "Standard deviation of packet length in backward direction",
    "Flow Bytes/s": "Flow throughput in bytes per second",
    "Flow Packets/s": "Flow throughput in packets per second",
    "Fwd Packets/s": "Forward direction packet rate",
    "Bwd Packets/s": "Backward direction packet rate",
    "Flow IAT Mean": "Mean inter-arrival time of flow packets",
    "Flow IAT Std": "Standard deviation of flow inter-arrival time",
    "Flow IAT Max": "Maximum inter-arrival time in the flow",
    "Flow IAT Min": "Minimum inter-arrival time in the flow",
    "Fwd IAT Total": "Total inter-arrival time for forward packets",
    "Fwd IAT Mean": "Mean inter-arrival time for forward packets",
    "Fwd IAT Std": "Std deviation of forward IAT",
    "Fwd IAT Max": "Maximum forward inter-arrival time",
    "Fwd IAT Min": "Minimum forward inter-arrival time",
    "Bwd IAT Total": "Total inter-arrival time for backward packets",
    "Bwd IAT Mean": "Mean inter-arrival time for backward packets",
    "Bwd IAT Std": "Std deviation of backward IAT",
    "Bwd IAT Max": "Maximum backward inter-arrival time",
    "Bwd IAT Min": "Minimum backward inter-arrival time",
    "Fwd PSH Flags": "Number of times PSH flag set in forward direction (also SYN proxy)",
    "Bwd PSH Flags": "Number of times PSH flag set in backward direction",
    "Fwd URG Flags": "Number of times URG flag set in forward direction",
    "Bwd URG Flags": "Number of times URG flag set in backward direction",
    "Fwd Header Length": "Total bytes used for headers in forward direction",
    "Bwd Header Length": "Total bytes used for headers in backward direction",
    "FIN Flag Count": "Number of packets with FIN flag set",
    "SYN Flag Count": "Number of packets with SYN flag set",
    "RST Flag Count": "Number of packets with RST flag set",
    "PSH Flag Count": "Number of packets with PSH flag set",
    "ACK Flag Count": "Number of packets with ACK flag set",
    "URG Flag Count": "Number of packets with URG flag set",
    "CWE Flag Count": "Number of packets with CWE flag set",
    "ECE Flag Count": "Number of packets with ECE flag set",
    "Min Packet Length": "Minimum length of a packet in the flow",
    "Max Packet Length": "Maximum length of a packet in the flow",
    "Packet Length Mean": "Mean length of packets in the flow",
    "Packet Length Std": "Standard deviation of packet length",
    "Packet Length Variance": "Variance of packet lengths",
    "Down/Up Ratio": "Download-to-upload packet ratio",
    "Fwd Avg Bytes/Bulk": "Average bytes per bulk transfer in forward direction",
    "Fwd Avg Packets/Bulk": "Average packets per bulk transfer in forward direction",
    "Fwd Avg Bulk Rate": "Average bulk rate in forward direction",
    "Bwd Avg Bytes/Bulk": "Average bytes per bulk transfer in backward direction",
    "Bwd Avg Packets/Bulk": "Average packets per bulk transfer in backward direction",
    "Bwd Avg Bulk Rate": "Average bulk rate in backward direction",
    "Init_Win_bytes_forward": "Initial TCP window size in forward direction",
    "Init_Win_bytes_backward": "Initial TCP window size in backward direction",
    "act_data_pkt_fwd": "Count of packets with at least 1 byte of TCP data payload (forward)",
    "min_seg_size_forward": "Minimum segment size observed in the forward direction",
    "Active Mean": "Mean time a flow was active before becoming idle",
    "Active Std": "Std deviation of active time",
    "Active Max": "Maximum time a flow was active before becoming idle",
    "Active Min": "Minimum time a flow was active before becoming idle",
    "Idle Mean": "Mean time a flow was idle before becoming active",
    "Idle Std": "Std deviation of idle time",
    "Idle Max": "Maximum time a flow was idle",
    "Idle Min": "Minimum time a flow was idle",
    # Derived
    "SYN_RST_Ratio": "SYN Flag Count (or Fwd PSH Flags proxy) / (RST Flag Count + 1) â€” elevated in SYN scans",
    "Fwd_Bwd_PktLen_Ratio": "Fwd Packet Length Mean / (Bwd Packet Length Mean + 1) â€” scan vs reply size asymmetry",
    "Bytes_Per_Packet": "(Total Fwd + Bwd bytes) / (Total Fwd + Bwd packets + 1) â€” near-zero in PortScan empty probes",
    "Short_Flow_Flag": "1 if Flow Duration < 1000 Âµs else 0 â€” PortScans are extremely short-lived",
    "Flag_Diversity": "Count of distinct TCP flag types set per flow â€” scans use few flag combinations",
    "Pkt_Rate_Asymmetry": "Fwd Packets/s âˆ’ Bwd Packets/s â€” positive asymmetry indicates more sent than received",
}

# Build metadata only for feature columns (exclude Label, Label_Encoded)
meta_rows = []
for col in df.columns:
    if col in ("Label", "Label_Encoded"):
        continue
    group = GROUP_MAP.get(col, "connection")
    desc = DESCRIPTION_MAP.get(col, f"Network flow feature: {col}")
    meta_rows.append({"feature_name": col, "group": group, "description": desc})

metadata_df = pd.DataFrame(meta_rows)
metadata_df.to_csv(METADATA_CSV, index=False)
print(f"  Saved feature metadata: {len(metadata_df)} features -> {METADATA_CSV}")

# ---------------------------------------------------------------------------
# 6. Save enriched dataset
# ---------------------------------------------------------------------------
print("\nSaving enriched dataset â€¦")
df.to_parquet(OUTPUT_PARQUET, engine="pyarrow", index=False)
final_shape = df.shape
print(f"  Saved: {final_shape[0]:,} rows x {final_shape[1]} columns -> {OUTPUT_PARQUET}")

# Verify Label is present
assert "Label" in df.columns, "Label column is missing from output!"
print(f"  Label column confirmed present. Unique values: {df['Label'].unique()}")

# ---------------------------------------------------------------------------
# 7. Write preprocessing report
# ---------------------------------------------------------------------------
print("\nWriting preprocessing report â€¦")

# Feature group breakdown
group_counts = metadata_df["group"].value_counts().sort_index()

# Substitution note
syn_note = (
    "No substitution needed â€” `SYN Flag Count` survived the drop step."
    if "SYN Flag Count" in df.columns
    else (
        "`SYN Flag Count` was dropped as redundant (perfect duplicate of `Fwd PSH Flags`, r=1.0). "
        "`Fwd PSH Flags` is used as the SYN proxy in `SYN_RST_Ratio`."
    )
)

eceflag_note = (
    "`ECE Flag Count` was dropped as redundant (r=1.0 with `RST Flag Count`). "
    "`RST Flag Count` (feature_a) is retained and used in `SYN_RST_Ratio`."
    if "ECE Flag Count" not in df.columns
    else "`ECE Flag Count` survived the drop step."
)

report_lines = [
    "# Phase 3 â€” Data Preprocessing & Derived Feature Engineering Report",
    "",
    f"**Input dataset:** `{INPUT_PARQUET}`  ",
    f"**Initial shape:** {initial_shape[0]:,} rows Ã— {initial_shape[1]} columns  ",
    f"**Final shape:** {final_shape[0]:,} rows Ã— {final_shape[1]} columns  ",
    "",
    "---",
    "",
    "## 1. High-Correlation Column Removal",
    "",
    f"Source: `{CORR_PAIRS_CSV}` â€” {len(corr_pairs)} pairs with |r| > 0.95  ",
    f"Strategy: keep `feature_a`, drop `feature_b` from each pair.  ",
    f"**Columns dropped ({len(cols_to_drop_corr)}):**",
    "",
]
for c in sorted(cols_to_drop_corr):
    report_lines.append(f"- `{c}`")

report_lines += [
    "",
    "---",
    "",
    "## 2. Zero-Variance Column Removal",
    "",
]
if zero_var_cols:
    report_lines.append(f"**Columns dropped ({len(zero_var_cols)}):**")
    report_lines.append("")
    for c in sorted(zero_var_cols):
        report_lines.append(f"- `{c}`")
else:
    report_lines.append("No constant (zero-variance) columns detected â€” none dropped.")

report_lines += [
    "",
    "---",
    "",
    "## 3. Derived Features Added",
    "",
    "| Feature | Formula | Interpretation |",
    "|---|---|---|",
    f"| `SYN_RST_Ratio` | `{syn_col}` / (`RST Flag Count` + 1) | Elevated in SYN scan flows |",
    "| `Fwd_Bwd_PktLen_Ratio` | `Fwd Packet Length Mean` / (`Bwd Packet Length Mean` + 1) | High value â†’ scanner sends larger than it receives |",
    "| `Bytes_Per_Packet` | (`Total Length of Fwd Packets` + `Total Length of Bwd Packets`) / (`Total Fwd Packets` + `Total Backward Packets` + 1) | Near-zero for PortScan empty probes |",
    "| `Short_Flow_Flag` | 1 if `Flow Duration` < 1000 Âµs else 0 | Binary: flags microsecond-duration flows |",
    f"| `Flag_Diversity` | Count of flag cols > 0 across {len(existing_flag_cols)} columns | Scans use few TCP flag types |",
    "| `Pkt_Rate_Asymmetry` | `Fwd Packets/s` âˆ’ `Bwd Packets/s` | Positive = more outbound than inbound |",
    "",
    "### Computed Value Ranges",
    "",
    "| Feature | Min | Max | Mean | Median |",
    "|---|---|---|---|---|",
]
for feat, r in derived_ranges.items():
    report_lines.append(
        f"| `{feat}` | {r['min']:.4f} | {r['max']:.4f} | {r['mean']:.4f} | {r['median']:.4f} |"
    )

report_lines += [
    "",
    "### Source-Column Substitution Notes",
    "",
    f"- {syn_note}",
    f"- {eceflag_note}",
    "",
    "---",
    "",
    "## 4. Final Dataset Summary",
    "",
    f"| Property | Value |",
    "| --- | --- |",
    f"| Rows | {final_shape[0]:,} |",
    f"| Columns (total incl. Label) | {final_shape[1]} |",
    f"| Feature columns (excl. Label, Label_Encoded) | {len(metadata_df)} |",
    f"| Columns removed (corr + zero-var) | {len(cols_to_drop_corr) + len(zero_var_cols)} |",
    f"| Derived features added | {len(derived_features)} |",
    "",
    "### Feature Group Breakdown",
    "",
    "| Group | Count |",
    "| --- | --- |",
]
for grp, cnt in group_counts.items():
    report_lines.append(f"| {grp} | {cnt} |")

report_lines += [
    "",
    "---",
    "",
    "## 5. Output Files",
    "",
    f"- `{OUTPUT_PARQUET}` â€” enriched dataset",
    f"- `{METADATA_CSV}` â€” feature metadata",
    f"- `{REPORT_MD}` â€” this report",
]

REPORT_MD.parent.mkdir(parents=True, exist_ok=True)
REPORT_MD.write_text("\n".join(report_lines), encoding="utf-8")
print(f"  Report written -> {REPORT_MD}")

print("\nPhase 3 complete.")
print(f"  Final dataset: {final_shape[0]:,} rows x {final_shape[1]} columns")
print(f"  Outputs:")
print(f"    {OUTPUT_PARQUET}")
print(f"    {METADATA_CSV}")
print(f"    {REPORT_MD}")

