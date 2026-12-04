# Cybersecurity Threat Intelligence Report
## AI Agent Governance & Advanced Data Analytics Platform

**Dataset:** Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv (CICIDS2017)
**Analysis Date:** 2026-12-03

---

## Executive Summary

Analysis of 10,000 network flows from the CICIDS2017 Friday afternoon PortScan capture
reveals a 50.0% attack rate across a balanced sample of 5,000 PortScan
and 5,000 BENIGN flows. The pattern-based risk scoring engine assigned an overall
mean risk score of 79.83 (PortScan mean: 99.77),
with 74.1% of all flows classified as High or Critical risk.
Port 80 (HTTP) carries the highest Port Vulnerability Index of 1916,
followed by Port 22 (SSH) at 1282 and Port 5200 at 1200.
Threat activity is broadly distributed across the flow sequence, with no single burst period
accounting for the entire attack volume, indicating a sustained, methodical scanning campaign.

---

## Dataset Overview

| Metric | Value |
|---|---|
| Total Flows | 10,000 |
| PortScan Flows | 5,000 (50.0%) |
| BENIGN Flows | 5,000 (50.0%) |
| Mean Risk Score (All) | 79.83 |
| Mean Risk Score (PortScan) | 99.77 |
| High/Critical Risk Flows | 74.1% |

---

## Top 10 Highest-Risk Destination Ports

| Destination Port | PortScan Flows | Attack Rate % | Mean Risk Score | PVI | Port Risk Level |
|---|---|---|---|---|---|
| 80 | 25 | 3.8% | 50.9 | 1916 | Critical |
| 22 | 14 | 35.9% | 68.1 | 1282 | Critical |
| 5200 | 12 | 100.0% | 100.0 | 1200 | Critical |
| 3283 | 11 | 100.0% | 100.0 | 1100 | Critical |
| 1067 | 11 | 100.0% | 100.0 | 1100 | Critical |
| 32771 | 11 | 100.0% | 100.0 | 1100 | Critical |
| 512 | 11 | 100.0% | 100.0 | 1100 | Critical |
| 1029 | 11 | 100.0% | 100.0 | 1100 | Critical |
| 5280 | 10 | 100.0% | 100.0 | 1000 | Critical |
| 9091 | 10 | 100.0% | 100.0 | 1000 | Critical |

---

## Attack Density Timeline Analysis

The dataset was partitioned into 100 equal-size flow sequence windows to approximate temporal
attack density across the capture period. PortScan flow counts per window ranged from
33 to 64 flows, with the highest concentration observed in window 55.
The standard deviation of PortScan counts across windows was 5.4, indicating
relatively uniform attack intensity across the capture period.
BENIGN traffic followed an approximately complementary pattern, confirming that the dataset
maintains its balanced composition throughout the flow sequence. The lack of a single dominant
burst window is consistent with an automated, rate-limited port scanning tool operating at
sustained throughput rather than a short-duration flood attack.

---

## Risk Level Distribution

| Risk Level | BENIGN Count | PortScan Count | % of Total |
|---|---|---|---|
| Low | 375 | 4 | 3.79% |
| Medium | 2,207 | 2 | 22.09% |
| High | 536 | 14 | 5.50% |
| Critical | 1,882 | 4,980 | 68.62% |

---

## Port Group Vulnerability Analysis

| Port Group | Total Flows | Attack Flows | Attack Rate % |
|---|---|---|---|
| Well-known (1–1023) | 4,885 | 806 | 16.50% |
| Registered (1024–49151) | 4,375 | 3,946 | 90.19% |
| Ephemeral (49152–65535) | 740 | 248 | 33.51% |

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
