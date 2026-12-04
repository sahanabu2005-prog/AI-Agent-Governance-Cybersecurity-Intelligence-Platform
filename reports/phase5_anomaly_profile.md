# Phase 5 -- Anomaly Profile Report

**Generated from:** `data/processed/scored_dataset.parquet`
**Analysis date:** Phase 5 completion

---

## 1. Attack Sub-Pattern Breakdown

PortScan flows were classified by their dominant TCP flag combination
(SYN proxy = `Fwd PSH Flags`, using `RST Flag Count` and `ACK Flag Count`).

| Sub-Pattern | Flow Count | % of PortScan |
|---|---:|---:|
| SYN only | 0 | 0.0% |
| SYN+RST | 0 | 0.0% |
| SYN+ACK | 0 | 0.0% |
| RST only | 0 | 0.0% |
| ACK only | 4 | 0.1% |
| Other | 4,996 | 99.9% |

**Total PortScan flows:** 5,000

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
| 1 | 80 | 1,916.0 | 25 | 76.64 |
| 2 | 22 | 1,282.0 | 14 | 91.57 |
| 3 | 5200 | 1,200.0 | 12 | 100.00 |
| 4 | 512 | 1,100.0 | 11 | 100.00 |
| 5 | 3283 | 1,100.0 | 11 | 100.00 |
| 6 | 32771 | 1,100.0 | 11 | 100.00 |
| 7 | 1067 | 1,100.0 | 11 | 100.00 |
| 8 | 1029 | 1,100.0 | 11 | 100.00 |
| 9 | 7938 | 1,000.0 | 10 | 100.00 |
| 10 | 8089 | 1,000.0 | 10 | 100.00 |

---

## 3. Anomalous BENIGN Flows

**Definition:** BENIGN flows (Label=0) with `Risk_Score - 50`.

- **Count:** 2,418 flows
- **Mean Risk Score:** 83.06
- **% of all BENIGN flows:** 48.4%

### Rule contributions in anomalous BENIGN flows (mean points per rule):

| Rule | Mean Contribution (pts) |
|---|---:|
| Rule 2 (SYN_RST_Ratio) | 20.00 |
| Rule 4 (Pkt_Rate_Asymmetry) | 19.59 |
| Rule 1 (Flow Duration) | 16.08 |
| Rule 5 (Short_Flow_Flag) | 15.22 |
| Rule 3 (Bytes_Per_Packet) | 12.17 |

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
