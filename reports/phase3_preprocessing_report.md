# Phase 3 â€” Data Preprocessing & Derived Feature Engineering Report

**Input dataset:** `data\processed\clean_dataset.parquet`  
**Initial shape:** 10,000 rows Ã— 80 columns  
**Final shape:** 10,000 rows Ã— 65 columns  

---

## 1. High-Correlation Column Removal

Source: `reports\phase2_high_correlation_pairs.csv` â€” 57 pairs with |r| > 0.95  
Strategy: keep `feature_a`, drop `feature_b` from each pair.  
**Columns dropped (11):**

- `Average Packet Size`
- `Avg Bwd Segment Size`
- `Avg Fwd Segment Size`
- `Bwd IAT Min`
- `Bwd IAT Total`
- `ECE Flag Count`
- `Idle Min`
- `Packet Length Std`
- `SYN Flag Count`
- `Subflow Bwd Bytes`
- `Subflow Fwd Bytes`

---

## 2. Zero-Variance Column Removal

**Columns dropped (10):**

- `Bwd Avg Bulk Rate`
- `Bwd Avg Bytes/Bulk`
- `Bwd Avg Packets/Bulk`
- `Bwd PSH Flags`
- `Bwd URG Flags`
- `CWE Flag Count`
- `Fwd Avg Bulk Rate`
- `Fwd Avg Bytes/Bulk`
- `Fwd Avg Packets/Bulk`
- `Fwd URG Flags`

---

## 3. Derived Features Added

| Feature | Formula | Interpretation |
|---|---|---|
| `SYN_RST_Ratio` | `Fwd PSH Flags` / (`RST Flag Count` + 1) | Elevated in SYN scan flows |
| `Fwd_Bwd_PktLen_Ratio` | `Fwd Packet Length Mean` / (`Bwd Packet Length Mean` + 1) | High value â†’ scanner sends larger than it receives |
| `Bytes_Per_Packet` | (`Total Length of Fwd Packets` + `Total Length of Bwd Packets`) / (`Total Fwd Packets` + `Total Backward Packets` + 1) | Near-zero for PortScan empty probes |
| `Short_Flow_Flag` | 1 if `Flow Duration` < 1000 Âµs else 0 | Binary: flags microsecond-duration flows |
| `Flag_Diversity` | Count of flag cols > 0 across 5 columns | Scans use few TCP flag types |
| `Pkt_Rate_Asymmetry` | `Fwd Packets/s` âˆ’ `Bwd Packets/s` | Positive = more outbound than inbound |

### Computed Value Ranges

| Feature | Min | Max | Mean | Median |
|---|---|---|---|---|
| `SYN_RST_Ratio` | 0.0000 | 1.0000 | 0.0251 | 0.0000 |
| `Fwd_Bwd_PktLen_Ratio` | 0.0000 | 1035.5000 | 1.6694 | 0.2857 |
| `Bytes_Per_Packet` | 0.0000 | 1265.0366 | 52.0626 | 2.6667 |
| `Short_Flow_Flag` | 0.0000 | 1.0000 | 0.6812 | 1.0000 |
| `Flag_Diversity` | 0.0000 | 2.0000 | 0.8200 | 1.0000 |
| `Pkt_Rate_Asymmetry` | -500000.0000 | 3000000.0000 | 21625.4938 | 0.0000 |

### Source-Column Substitution Notes

- `SYN Flag Count` was dropped as redundant (perfect duplicate of `Fwd PSH Flags`, r=1.0). `Fwd PSH Flags` is used as the SYN proxy in `SYN_RST_Ratio`.
- `ECE Flag Count` was dropped as redundant (r=1.0 with `RST Flag Count`). `RST Flag Count` (feature_a) is retained and used in `SYN_RST_Ratio`.

---

## 4. Final Dataset Summary

| Property | Value |
| --- | --- |
| Rows | 10,000 |
| Columns (total incl. Label) | 65 |
| Feature columns (excl. Label, Label_Encoded) | 63 |
| Columns removed (corr + zero-var) | 21 |
| Derived features added | 6 |

### Feature Group Breakdown

| Group | Count |
| --- | --- |
| IAT | 19 |
| connection | 11 |
| derived | 6 |
| flag | 6 |
| rate | 4 |
| volume | 17 |

---

## 5. Output Files

- `data\processed\features_engineered.parquet` â€” enriched dataset
- `data\processed\feature_metadata.csv` â€” feature metadata
- `reports\phase3_preprocessing_report.md` â€” this report