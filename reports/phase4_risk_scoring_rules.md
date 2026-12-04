# Phase 4 — Risk Scoring Rules

Each rule contributes 0–20 points. The five rules are summed to produce
a **Risk Score (0–100)** for every flow record.

---

## Rule 1 — Flow Duration

**Feature:** `Flow Duration` (microseconds)

**Thresholds (from Phase 2 statistical profile):**
- Low threshold (max risk): PortScan group median = **50.0 µs**
- High threshold (zero risk): BENIGN group median = **32,186.5 µs**

**Scoring formula:**
`score = 20 × (1 − (value − 50.0) / (32,186.5 − 50.0))`, clipped to [0, 20].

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
- Low threshold (zero risk): BENIGN group median = **0.0000**
- High threshold (max risk): PortScan group 75th percentile = **0.0000**

**Scoring formula:**
`score = 20 × (value − 0.0000) / (0.0000 − 0.0000)`, clipped to [0, 20].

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
- Low threshold (max risk): PortScan group 25th percentile = **2.0000** bytes/packet
- High threshold (zero risk): BENIGN group median = **51.8211** bytes/packet

**Scoring formula:**
`score = 20 × (1 − (value − 2.0000) / (51.8211 − 2.0000))`, clipped to [0, 20].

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
- Low threshold (zero risk): BENIGN group median = **0.0000** pkts/s
- High threshold (max risk): PortScan group 75th percentile = **0.0000** pkts/s

**Scoring formula:**
`score = 20 × (value − 0.0000) / (0.0000 − 0.0000)`, clipped to [0, 20].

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
