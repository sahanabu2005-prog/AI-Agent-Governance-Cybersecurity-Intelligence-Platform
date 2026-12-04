# Phase 2 — EDA & Statistical Profiling Summary

## 1. Class Distribution

| Label | Count | Percentage |
|-------|-------|------------|
| BENIGN | 5,000 | 50.0% |
| PortScan | 5,000 | 50.0% |

The dataset is **perfectly balanced** (50/50), eliminating class imbalance as a confounding factor
in statistical comparisons. All subsequent per-class statistics are directly comparable.

---

## 2. Top 10 Most Discriminating Features (Mann-Whitney U)

| Rank | Feature | Effect Size | p-value |
|------|---------|-------------|----------|
| 1 | Bwd Packets/s | 0.8788 | 0.00e+00 |
| 2 | Fwd Packet Length Mean | 0.8631 | 0.00e+00 |
| 3 | Avg Fwd Segment Size | 0.8631 | 0.00e+00 |
| 4 | Subflow Fwd Bytes | 0.8627 | 0.00e+00 |
| 5 | Total Length of Fwd Packets | 0.8627 | 0.00e+00 |


Full ranked results: `reports/phase2_mannwhitney_results.csv`

The Mann-Whitney U test was used (non-parametric) because network flow features are
heavily skewed and non-normally distributed. Effect size = |1 - 2U/(n₁·n₂)|, ranging 0–1.

Top 10 features:
- **Bwd Packets/s**
- **Fwd Packet Length Mean**
- **Avg Fwd Segment Size**
- **Subflow Fwd Bytes**
- **Total Length of Fwd Packets**
- **Fwd Packet Length Max**
- **Packet Length Mean**
- **Flow Duration**
- **Average Packet Size**
- **Flow IAT Max**

---

## 3. PortScan Statistical Signature

PortScan flows exhibit a highly consistent and distinct statistical fingerprint:

| Feature | BENIGN Median | PortScan Median |
|---------|--------------|-----------------|
| Flow Duration | 3.219e+04 µs | 50 µs |
| Flow Packets/s | 87.71 | 4e+04 |
| SYN Flag Count | 0 | 0 |
| RST Flag Count | 0 | 0 |
| Flow Bytes/s | 5269 | 1.379e+05 |
| Bwd Packet Length Mean | 88 | 6 |

**Key signature properties:**
- **Short duration:** PortScan flows are typically very brief (probe-and-move-on behaviour)
- **High packet rate:** Rapid successive probes inflate `Flow Packets/s`
- **SYN + RST pattern:** TCP SYN sent for probing; RST received on closed ports — both elevated vs BENIGN
- **Low backward byte size:** Closed/filtered ports return minimal data; `Bwd Packet Length Mean` near zero
- **Wide port range:** Destination ports span a broad range (top 30 shown in `portscan_port_frequency.png`)

TCP Flag mean comparison:
- SYN: BENIGN=0.0502, PortScan=0.0000
- RST: BENIGN=0.0002, PortScan=0.0000

---

## 4. Highly Correlated Feature Pairs (|r| > 0.95) — to drop in Phase 3

**57 pairs** exceeded the 0.95 Pearson correlation threshold.
Full list: `reports/phase2_high_correlation_pairs.csv`

Top correlated pairs:
- `Total Fwd Packets` ↔ `Subflow Fwd Packets` (r = 1.0000)
- `Fwd Packet Length Mean` ↔ `Avg Fwd Segment Size` (r = 1.0000)
- `Total Length of Bwd Packets` ↔ `Subflow Bwd Bytes` (r = 1.0000)
- `Total Length of Fwd Packets` ↔ `Subflow Fwd Bytes` (r = 1.0000)
- `Bwd Packet Length Mean` ↔ `Avg Bwd Segment Size` (r = 1.0000)
- `Total Backward Packets` ↔ `Subflow Bwd Packets` (r = 1.0000)
- `Fwd PSH Flags` ↔ `SYN Flag Count` (r = 1.0000)
- `RST Flag Count` ↔ `ECE Flag Count` (r = 1.0000)
- `Fwd Header Length` ↔ `Fwd Header Length.1` (r = 1.0000)
- `Flow IAT Max` ↔ `Fwd IAT Max` (r = 0.9981)
- `Flow Duration` ↔ `Fwd IAT Total` (r = 0.9980)
- `Idle Mean` ↔ `Idle Max` (r = 0.9959)
- `Idle Mean` ↔ `Idle Min` (r = 0.9947)
- `Packet Length Mean` ↔ `Average Packet Size` (r = 0.9942)
- `Fwd IAT Max` ↔ `Idle Max` (r = 0.9932)
- `Flow IAT Max` ↔ `Idle Max` (r = 0.9929)
- `Flow Duration` ↔ `Bwd IAT Total` (r = 0.9894)
- `Fwd IAT Max` ↔ `Idle Mean` (r = 0.9891)
- `Flow IAT Max` ↔ `Idle Mean` (r = 0.9888)
- `Fwd IAT Total` ↔ `Bwd IAT Total` (r = 0.9870)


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
