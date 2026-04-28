# Threat Investigation & Detection Pipeline

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Splunk](https://img.shields.io/badge/Splunk-SIEM%20Detections-FF6900?style=for-the-badge&logo=splunk&logoColor=white)
![Wireshark](https://img.shields.io/badge/Wireshark-Traffic%20Analysis-1679A7?style=for-the-badge&logo=wireshark&logoColor=white)
![Status](https://img.shields.io/badge/Status-Complete-brightgreen?style=for-the-badge)
![Category](https://img.shields.io/badge/Category-Threat%20Detection%20%7C%20DFIR-8B0000?style=for-the-badge)

---

## Project Overview

This project implements an **end-to-end threat investigation and detection pipeline**, simulating a real-world SOC analyst workflow against malicious network traffic.

The pipeline covers:
- Synthetic C2/malware traffic generation (Zeek-compatible conn + DNS logs)
- Automated detection of beaconing, DGA domains, known-bad indicators, and tunnels
- IOC extraction formatted for threat intel platforms
- Attack timeline reconstruction from raw log data
- 7 production-ready Splunk SPL detection rules

---

## Problem Statement

> **Given raw network traffic logs, can we reliably detect command-and-control activity, identify compromised hosts, and reconstruct the attacker's timeline - automatically, before a human analyst reviews a single packet?**

Modern threats rely on:
- **Beaconing implants** - periodic callbacks with low jitter to evade behavioral detection
- **DGA** (Domain Generation Algorithms) - high-entropy domains that defeat static blocklists
- **Long-duration tunnels** - persistent TCP sessions masquerading as normal HTTPS traffic
- **Known-bad infrastructure** - C2 IPs and domains tied to active threat actor campaigns

---

## Environment & Tools

| Component       | Detail                                                    |
|-----------------|-----------------------------------------------------------|
| Language        | Python 3.10+                                              |
| Network Analysis| Wireshark / Zeek conn + DNS log format                    |
| SIEM            | Splunk SPL (7 detection rules)                            |
| Key Libraries   | `pandas`, `numpy`, `matplotlib`, `tabulate`, `colorama`  |
| Log Formats     | Zeek `conn.log` TSV, generic CSV (column-normalized)      |
| Output          | CSV findings, JSON IOCs, Markdown timeline, PNG charts    |

---

## Repository Structure

```
threat-detection-pipeline/
├── analysis/
│   ├── c2_beacon_detector.py        # Core: beaconing, DGA, port, tunnel detection
│   ├── timeline_reconstructor.py    # Merges findings → chronological attack timeline
│   └── visualize_results.py         # 4-chart output: severity, types, timing, talkers
├── detections/splunk/
│   ├── detection_rules.spl          # 7 Splunk SPL detection rules
│   └── threat_intel_domains.csv     # IOC lookup table (domain → actor/family)
├── scripts/
│   └── generate_traffic.py          # Synthetic C2/benign traffic generator
├── screenshots/                     # Pipeline output screenshots
├── data/                            # Auto-generated conn.csv + dns.csv
├── results/                         # Pipeline output (findings.csv, iocs.json)
├── run_pipeline.sh                  # One-command pipeline orchestrator
├── requirements.txt
└── README.md
```

---

## Methodology

### Step 1 - Traffic Generation

Generated a realistic synthetic network dataset using `scripts/generate_traffic.py`, simulating compromised internal hosts with distinct C2 behaviors:

| Host           | Behavior                                        | C2 IP              | Port |
|----------------|-------------------------------------------------|--------------------|------|
| `10.10.1.50`   | Cobalt Strike-style beacon (60s ±0.4s jitter)  | `185.220.101.42`   | 443  |
| `10.10.1.50`   | Reverse HTTPS tunnel (3194s duration)           | `185.220.101.42`   | 443  |
| `10.10.1.50`   | DGA domain queries (entropy 3.8–4.1)            | -                  | -    |
| `10.10.2.77`   | Slower beacon (120s ±0.71s jitter)              | `194.165.16.5`     | 8080 |
| `10.10.2.77`   | Known-bad domain lookups                        | -                  | -    |
| `10.10.3.200`  | Suspicious port outbound (4444, 1337)           | `52.88.14.66`      | 4444 |

---

### Step 2 - Detection Modules

Four independent detection engines run against the ingested logs:

| Detector              | Technique                                                    | Threshold                         |
|-----------------------|--------------------------------------------------------------|-----------------------------------|
| **Beaconing**         | Group by (src, dst, port) → compute inter-arrival std-dev    | `std < 5.0s`, `count ≥ 6`         |
| **DGA Domain**        | Shannon entropy on subdomain label                           | `entropy > 3.8`, `label_len > 8`  |
| **Known-Bad Lookup**  | Exact-match against threat intel domain set                  | Any match → CRITICAL              |
| **Long Connection**   | Duration threshold on outbound TCP sessions                  | `duration ≥ 300s`                 |

---

### Step 3 - IOC Extraction

All confirmed findings are post-processed into a clean IOC set:
- **49 malicious external IPs** - ready for firewall block list or SIEM watchlist
- **7 suspicious domains** - including DGA-generated and known-bad C2 domains

---

### Step 4 - Splunk Detection Rules

Seven production-ready SPL rules replicate the Python detectors in a real-time SIEM context:

| Rule | Detection                      | Key Logic                                              |
|------|--------------------------------|--------------------------------------------------------|
| 1    | C2 Beaconing                   | `stdev(duration)` groupby + beacon score formula       |
| 2    | DGA Domain (High Entropy)      | Per-character frequency entropy in SPL                 |
| 3    | Known-Bad Domain Lookup        | `inputlookup` against `threat_intel_domains.csv`       |
| 4    | Suspicious Port Outbound       | `dest_port IN (4444, 1337, 31337, 9001, 9002)`         |
| 5    | Long Duration Connections      | `duration_min >= 5` with bytes ratio analysis          |
| 6    | Beaconing (MLTK/DBSCAN)        | ML Toolkit clustering on inter-arrival time deltas     |
| 7    | Data Exfiltration Anomaly      | Z-score on hourly outbound bytes vs 24h rolling baseline |

---

## Results

| Metric                        | Value |
|-------------------------------|-------|
| Total Connections Analyzed    | 358   |
| Total DNS Records Analyzed    | 173   |
| Total Alerts Generated        | **77**|
| Compromised Hosts Identified  | 3     |
| Malicious External IPs (IOCs) | **49**|
| Suspicious Domains (IOCs)     | **7** |
| CRITICAL Alerts               | 3     |
| HIGH Alerts                   | 71    |
| MEDIUM Alerts                 | 3     |

---

## Screenshots

### Detection Output - C2 Beaconing & Threat Analysis
![C2 Beaconing and Threat Detection Results](screenshots/C2-beaconing-and-threat-detection-results_png.png)

*358 connections and 173 DNS records analyzed. Pipeline detected beaconing (120.07s avg interval, 0.71s std-dev), a 3194-second persistent tunnel, and flagged 77 total findings across 4 detection modules.*

---

### High Severity Threat Detections
![High Severity Threat Detections](screenshots/High-severity-threat-detections_png.png)

*68 SUSPICIOUS_PORT events flagged across multiple internal hosts. 3 CRITICAL KNOWN_BAD_DOMAIN hits on `10.10.2.77` contacting `update-service.net`, `cdn-delivery.xyz`, and `analytics-ping.io` - all tied to active C2 infrastructure.*

---

### Extracted Threat Intelligence - IOCs
![Extracted Threat Intelligence IOCs](screenshots/extracted-threat-intelligence-iocs_png.png)

*49 malicious IPs and 7 suspicious domains extracted. Domains include DGA-generated FQDNs (`3ukqpxnsaviqjh0yy.info`, `mlw15y05bck78hnpd.biz`) and known-bad C2 domains (`update-service.net`, `cdn-delivery.xyz`).*

---

### Structured Detection Findings Dataset
![Detection Findings Dataset](screenshots/detection-findings-dataset_png.png)

*`findings.csv` structured output - each row contains detection type, source IP, destination IP, port, severity, and timing metadata. Ready for SIEM import or threat intel enrichment.*

---

### IOC Extraction & Results Summary
![IOC Extraction and Results Summary](screenshots/Ioc-extraction-and-results-summary_png.png)

*DGA entropy scores ranging 3.807–4.122 across 4 algorithmically-generated domains queried by `10.10.1.50`. Pipeline output: `findings.csv` (6,022 bytes) and `iocs.json` (1,341 bytes) saved to `results/`.*

---

## Key Findings

**Beaconing confirmed:** Host `10.10.2.77` exhibits automated callback behavior with an average inter-arrival time of **120.07 seconds and only 0.71s jitter** - consistent with a Cobalt Strike or Sliver implant operating in default sleep mode.

**DGA activity detected:** Host `10.10.1.50` queried 4 algorithmically-generated domains with Shannon entropy scores between **3.807–4.122**. High-entropy subdomains indicate an active DGA-based C2 fallback channel cycling through a seed-based wordlist.

**Known-bad infrastructure:** Three domains queried by `10.10.2.77` match threat intel entries associated with active C2 campaigns - all rated CRITICAL severity.

**Tunnel exfiltration suspected:** A **3194-second TCP session** from `10.10.1.50` to the C2 IP on port 443 indicates a persistent HTTPS-tunneled channel, likely used for interactive access or staged data exfiltration.

---

## How to Run

```bash
# 1. Clone the repository
git clone https://github.com/YOUR_USERNAME/threat-detection-pipeline
cd threat-detection-pipeline

# 2. Install dependencies (use Anaconda Prompt on Windows)
pip install -r requirements.txt

# 3. Generate synthetic traffic
python scripts/generate_traffic.py

# 4. Run detection pipeline
python analysis/c2_beacon_detector.py --conn data/conn.csv --dns data/dns.csv --out results

# 5. Reconstruct attack timeline
python analysis/timeline_reconstructor.py

# 6. Generate visualizations
python analysis/visualize_results.py
```

---

## Limitations

- Synthetic dataset (n=358 connections) - directional, not statistically representative of production traffic volumes
- Beaconing detector uses connection duration std-dev as interval proxy; true precision requires Zeek `ts` field timestamps
- No JA3/JA3S hash analysis - requires full Zeek SSL log integration
- No lateral movement detection - requires SMB/RDP log sources

---

## Possible Extensions

- [ ] Integrate with real PCAP files via `pyshark` or Zeek live capture
- [ ] Add JA3/JA3S TLS fingerprinting for C2 framework identification (Cobalt Strike, Sliver, Havoc)
- [ ] MISP/OpenCTI API integration for automated IOC submission
- [ ] Elastic SIEM detection rules (EQL) as alternative to Splunk SPL
- [ ] Graph-based C2 infrastructure mapping using NetworkX

---

## Skills Demonstrated

- Threat Detection & DFIR
- C2 Beaconing Analysis (inter-arrival timing, jitter profiling)
- DGA Detection via Shannon Entropy
- IOC Extraction and Threat Intel Correlation
- Splunk SPL - 7 detection rules including MLTK (DBSCAN)
- Python - end-to-end security automation pipeline
- Attack Timeline Reconstruction
- Wireshark / Zeek network log analysis

---

## Author

**Leena Sai Sree Maridi**
Cybersecurity Graduate Student | Threat Detection & DFIR

---

*Conducted in a controlled, simulated environment for educational and research purposes only.*
