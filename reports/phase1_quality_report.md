# Phase 1 — Data Quality Report

## Dataset Overview

| Property | Value |
|---|---|
| Source file | `Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv` |
| Rows (raw) | 10,000 |
| Columns (raw) | 79 |
| Rows (cleaned) | 10,000 |
| Columns (cleaned) | 80 |

## Null Value Counts (columns with nulls only)

No null values found in raw data.

## Infinite Value Counts (before replacement)

No infinite values found.

## Rows Removed During Cleaning

| Reason | Count |
|---|---|
| NaN rows (after inf replacement) | 0 |
| Exact duplicate rows | 0 |
| **Total removed** | **0** |

## Class Distribution

| Label | Count | Percentage |
|---|---|---|
| BENIGN | 5,000 | 50.00% |
| PortScan | 5,000 | 50.00% |

## Column Data Types Summary

| dtype | Column Count |
|---|---|
| int64 | 55 |
| float64 | 24 |
| str | 1 |

## Column Name Issues Found and Resolved

No duplicate column names detected after stripping.

All column names had leading/trailing whitespace stripped with `.str.strip()`.

## Final Cleaned Dataset Shape

- **Rows:** 10,000
- **Columns:** 80
- **File:** `data\processed\clean_dataset.parquet`
