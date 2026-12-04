"""
Phase 1 — Data Ingestion & Quality Audit
AI Agent Governance, Cybersecurity Intelligence and Advanced Data Analytics Platform

Produces:
  data/processed/clean_dataset.parquet
  data/processed/label_map.json
  reports/phase1_quality_report.md
"""

import os
import shutil
import json
import numpy as np
import pandas as pd

# ---------------------------------------------------------------------------
# 1. Create project folder structure
# ---------------------------------------------------------------------------
DIRS = [
    "data/raw",
    "data/processed",
    "reports/figures",
    "reports/threat_intelligence",
    "notebooks",
    "app",
]
for d in DIRS:
    os.makedirs(d, exist_ok=True)
    print(f"[dir]  {d}/")

# ---------------------------------------------------------------------------
# 2. Copy source CSV into data/raw/
# ---------------------------------------------------------------------------
SRC_CSV = "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv"
RAW_CSV = os.path.join("data", "raw", SRC_CSV)

if not os.path.exists(RAW_CSV):
    shutil.copy2(SRC_CSV, RAW_CSV)
    print(f"[copy] {SRC_CSV} -> {RAW_CSV}")
else:
    print(f"[skip] {RAW_CSV} already exists")

# ---------------------------------------------------------------------------
# 3. Load CSV and strip column-name whitespace
# ---------------------------------------------------------------------------
print("\n[load] Reading CSV ...")
df_raw = pd.read_csv(RAW_CSV, low_memory=False)
print(f"       Raw shape: {df_raw.shape}")

# Strip whitespace from all column names
df_raw.columns = df_raw.columns.str.strip()

# Deduplicate the second 'Fwd Header Length' column
cols = list(df_raw.columns)
seen: dict[str, int] = {}
new_cols = []
for c in cols:
    if c in seen:
        seen[c] += 1
        new_cols.append(f"{c}.{seen[c]}")
    else:
        seen[c] = 0
        new_cols.append(c)
if new_cols != cols:
    duplicates_renamed = [
        (orig, new) for orig, new in zip(cols, new_cols) if orig != new
    ]
    df_raw.columns = new_cols
    print(f"[dedup] Renamed duplicate columns: {duplicates_renamed}")
else:
    duplicates_renamed = []

rows_original = len(df_raw)
cols_original = len(df_raw.columns)
print(f"       Columns after strip+dedup: {cols_original}")

# ---------------------------------------------------------------------------
# 4. Audit null values
# ---------------------------------------------------------------------------
null_counts = df_raw.isnull().sum()
null_cols = null_counts[null_counts > 0]
print(f"\n[null] Columns with nulls: {len(null_cols)}")
print(null_cols.to_string() if not null_cols.empty else "  (none)")

# ---------------------------------------------------------------------------
# 5. Audit infinite values BEFORE replacement
# ---------------------------------------------------------------------------
numeric_cols = df_raw.select_dtypes(include=[np.number]).columns
inf_counts = (
    df_raw[numeric_cols]
    .apply(lambda s: np.isinf(s).sum())
)
inf_cols = inf_counts[inf_counts > 0]
print(f"\n[inf]  Columns with Infinity values: {len(inf_cols)}")
print(inf_cols.to_string() if not inf_cols.empty else "  (none)")

# Replace ±inf with NaN
df = df_raw.replace([np.inf, -np.inf], np.nan)

# ---------------------------------------------------------------------------
# 6. Drop NaN rows (after inf->NaN replacement)
# ---------------------------------------------------------------------------
rows_before_nan_drop = len(df)
df = df.dropna()
nan_rows_dropped = rows_before_nan_drop - len(df)
print(f"\n[nan]  Rows dropped (NaN after inf replacement): {nan_rows_dropped}")

# ---------------------------------------------------------------------------
# 7. Detect and drop exact duplicate rows
# ---------------------------------------------------------------------------
dup_count = int(df.duplicated().sum())
df = df.drop_duplicates()
print(f"[dup]  Exact duplicate rows dropped: {dup_count}")

rows_clean = len(df)
print(f"\n[shape] Cleaned shape: {df.shape}")

# ---------------------------------------------------------------------------
# 8. Class distribution
# ---------------------------------------------------------------------------
label_col = "Label"
class_dist = df[label_col].value_counts()
print(f"\n[class] Distribution:\n{class_dist.to_string()}")

# ---------------------------------------------------------------------------
# 9. Encode labels and save mapping
# ---------------------------------------------------------------------------
label_map = {"BENIGN": 0, "PortScan": 1}
df["Label_Encoded"] = df[label_col].map(label_map)

label_map_path = os.path.join("data", "processed", "label_map.json")
with open(label_map_path, "w") as f:
    json.dump(label_map, f, indent=2)
print(f"\n[save] label_map.json -> {label_map_path}")

# ---------------------------------------------------------------------------
# 10. Save cleaned DataFrame to parquet
# ---------------------------------------------------------------------------
parquet_path = os.path.join("data", "processed", "clean_dataset.parquet")
df.to_parquet(parquet_path, engine="pyarrow", index=False)
print(f"[save] clean_dataset.parquet -> {parquet_path}")

# ---------------------------------------------------------------------------
# 11. Write data quality report
# ---------------------------------------------------------------------------
report_path = os.path.join("reports", "phase1_quality_report.md")

total_removed = nan_rows_dropped + dup_count
benign_count = int(class_dist.get("BENIGN", 0))
portscan_count = int(class_dist.get("PortScan", 0))
benign_pct = benign_count / rows_clean * 100
portscan_pct = portscan_count / rows_clean * 100

dtype_summary = df.dtypes.value_counts().reset_index()
dtype_summary.columns = ["dtype", "count"]

with open(report_path, "w", encoding="utf-8") as rpt:
    rpt.write("# Phase 1 — Data Quality Report\n\n")
    rpt.write("## Dataset Overview\n\n")
    rpt.write(f"| Property | Value |\n|---|---|\n")
    rpt.write(f"| Source file | `{SRC_CSV}` |\n")
    rpt.write(f"| Rows (raw) | {rows_original:,} |\n")
    rpt.write(f"| Columns (raw) | {cols_original} |\n")
    rpt.write(f"| Rows (cleaned) | {rows_clean:,} |\n")
    rpt.write(f"| Columns (cleaned) | {len(df.columns)} |\n\n")

    rpt.write("## Null Value Counts (columns with nulls only)\n\n")
    if null_cols.empty:
        rpt.write("No null values found in raw data.\n\n")
    else:
        rpt.write("| Column | Null Count |\n|---|---|\n")
        for col, cnt in null_cols.items():
            rpt.write(f"| {col} | {cnt:,} |\n")
        rpt.write("\n")

    rpt.write("## Infinite Value Counts (before replacement)\n\n")
    if inf_cols.empty:
        rpt.write("No infinite values found.\n\n")
    else:
        rpt.write("| Column | Infinity Count |\n|---|---|\n")
        for col, cnt in inf_cols.items():
            rpt.write(f"| {col} | {cnt:,} |\n")
        rpt.write("\n")

    rpt.write("## Rows Removed During Cleaning\n\n")
    rpt.write(f"| Reason | Count |\n|---|---|\n")
    rpt.write(f"| NaN rows (after inf replacement) | {nan_rows_dropped:,} |\n")
    rpt.write(f"| Exact duplicate rows | {dup_count:,} |\n")
    rpt.write(f"| **Total removed** | **{total_removed:,}** |\n\n")

    rpt.write("## Class Distribution\n\n")
    rpt.write("| Label | Count | Percentage |\n|---|---|---|\n")
    rpt.write(f"| BENIGN | {benign_count:,} | {benign_pct:.2f}% |\n")
    rpt.write(f"| PortScan | {portscan_count:,} | {portscan_pct:.2f}% |\n\n")

    rpt.write("## Column Data Types Summary\n\n")
    rpt.write("| dtype | Column Count |\n|---|---|\n")
    for _, row in dtype_summary.iterrows():
        rpt.write(f"| {row['dtype']} | {row['count']} |\n")
    rpt.write("\n")

    rpt.write("## Column Name Issues Found and Resolved\n\n")
    if duplicates_renamed:
        rpt.write("The following duplicate column names were detected after whitespace stripping "
                  "and renamed by appending a numeric suffix:\n\n")
        rpt.write("| Original Name | Renamed To |\n|---|---|\n")
        for orig, new in duplicates_renamed:
            rpt.write(f"| `{orig}` | `{new}` |\n")
        rpt.write("\n")
    else:
        rpt.write("No duplicate column names detected after stripping.\n\n")
    rpt.write("All column names had leading/trailing whitespace stripped with `.str.strip()`.\n\n")

    rpt.write("## Final Cleaned Dataset Shape\n\n")
    rpt.write(f"- **Rows:** {rows_clean:,}\n")
    rpt.write(f"- **Columns:** {len(df.columns)}\n")
    rpt.write(f"- **File:** `{parquet_path}`\n")

print(f"[save] phase1_quality_report.md -> {report_path}")
print("\n[done] Phase 1 complete.")
