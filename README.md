<div align="center">

# 🛡️ Splunk SOC Detection Engineering Lab

**Production-Style Windows & Sysmon SPL Detection Rules · MITRE ATT&CK Mapped · Local Python Simulator · Automated Alert Reports**

[![Tests](https://img.shields.io/badge/pytest-2%20passed-22c55e?style=flat-square&logo=pytest&logoColor=white)](tests/test_detections.py)
[![Rules](https://img.shields.io/badge/SPL_Rules-6_Active-0ea5e9?style=flat-square&logo=splunk&logoColor=white)](spl_queries/)
[![MITRE](https://img.shields.io/badge/MITRE_ATT%26CK-6_Techniques-dc2626?style=flat-square)](https://attack.mitre.org/)
[![Alerts](https://img.shields.io/badge/Simulated_Alerts-7_(2_Crit%20|%204_High%20|%201_Med)-f97316?style=flat-square)](reports/detection_report.html)
[![Python](https://img.shields.io/badge/Python-3.11+-3776AB?style=flat-square&logo=python&logoColor=white)](scripts/simulate_detections.py)

</div>

---

## 📸 Live Detection Alert Report

![Splunk SOC Detection Engineering Lab — Alert Report](docs/screenshots/detection_report.png)

> **Built for real SOC triage workflows:** Every detection rule ships with documented **MITRE ATT&CK mapping**, **severity**, **false-positive exclusions**, and a **runnable Python validation harness** that tests real attack vs. benign telemetry.

---

## 🎯 Why This Project Matters

Most entry-level Splunk repos stop at pasting unverified query snippets. This lab demonstrates the **complete Detection-as-Code loop**:

1. **Detection Engineering:** 6 real-world **SPL queries** covering initial access, execution, persistence, privilege escalation, and C2 egress.
2. **Noise Reduction / Tuning:** Benign events (`WIN-WS05` typo login, `WIN-WS02` `Get-Date`, approved `svc_iam_provision` account creation) are explicitly filtered to prevent alert fatigue.
3. **Executable Validation:** `scripts/simulate_detections.py` replays anonymized Windows Security & Sysmon JSON logs, triggering **7 verified alerts** and generating `reports/alerts.json` + `reports/detection_report.html`.
4. **Automated Regression Tests:** `pytest` verifies every rule fires on true positives and stays silent on benign baselines.

---

## 🏗️ Architecture

```mermaid
flowchart LR
    Win["Windows Security Logs<br/>(4625 · 4720 · 4732)"] --> Ingest["Telemetry Layer<br/>(sample_logs/*.json or<br/>Splunk Universal Forwarder)"]
    Sysmon["Sysmon Telemetry<br/>(Event IDs 1 · 3)"] --> Ingest
    Ingest --> Engine["SPL Rules (spl_queries/*.spl)<br/>& Python Simulator"]
    Engine --> Filter["False-Positive Tuning<br/>(RFC1918 · IAM Allowlist)"]
    Filter --> Out["JSON + Dark-Mode HTML<br/>Alert Report"]
    Filter --> Tests["pytest Verification<br/>(2/2 Passing)"]
```

---

## 🗺️ Detection Rules Matrix (MITRE ATT&CK Mapped)

| # | SPL Rule | Attack Behavior Detected | Event Source / ID | MITRE ATT&CK | Severity | False-Positive Tuning |
| :-: | :--- | :--- | :--- | :--- | :-: | :--- |
| 1 | [`01_brute_force_logins.spl`](spl_queries/01_brute_force_logins.spl) | Password guessing bursts (`≥5` failures / 5m) | Windows Security `4625` | `T1110.001` | 🟠 **HIGH** | Exclude vulnerability scanners & service accounts |
| 2 | [`02_suspicious_powershell.spl`](spl_queries/02_suspicious_powershell.spl) | Encoded / hidden / download-cradle PowerShell | Sysmon `Event ID 1` | `T1059.001` | 🔴 **CRITICAL** | Baseline IT scripts by `ParentImage` & `SHA256` |
| 3 | [`03_new_user_creation.spl`](spl_queries/03_new_user_creation.spl) | Unauthorized local account creation | Windows Security `4720` | `T1136.001` | 🟠 **HIGH** | Exclude approved `svc_iam_provision` / `SCCM_Account` |
| 4 | [`04_privilege_escalation_groups.spl`](spl_queries/04_privilege_escalation_groups.spl) | Additions to privileged admin groups | Security `4728 / 4732 / 4756` | `T1098` | 🔴 **CRITICAL** | Cross-check change tickets & PAM workflows |
| 5 | [`05_rare_port_connections.spl`](spl_queries/05_rare_port_connections.spl) | Outbound connections on rare public ports | Sysmon `Event ID 3` | `T1571` | 🟡 **MEDIUM** | Exclude RFC1918 private IPs & standard web/mail ports |
| 6 | [`06_failed_rdp_bursts.spl`](spl_queries/06_failed_rdp_bursts.spl) | Failed RDP brute-force bursts (`Logon_Type=10`) | Windows Security `4625` | `T1021.001` | 🟠 **HIGH** | Correlate with subsequent `4624` (`Logon_Type=10`) |

---

## ⏱️ Simulated Attack Timeline (`sample_logs/`)

| Timestamp (UTC) | Host | Activity | Verdict |
| :--- | :--- | :--- | :--- |
| `09:00:01 – 09:01:05` | `WIN-WS01` | 6 failed logons from `185.220.101.14` across `admin`, `svc_sql`, `backup`, `root` | 🟠 **Alert: `T1110.001`** |
| `09:03:11` | `WIN-WS01.corp.local` | `cmd.exe` spawned `powershell.exe -NoP -W Hidden -EncodedCommand ...` | 🔴 **Alert: `T1059.001`** |
| `09:04:00` | `WIN-WS02.corp.local` | `explorer.exe` ran benign `powershell.exe Get-Date` | ✅ **Filtered (Benign)** |
| `09:05:10 – 09:05:44` | `WIN-SRV02` | 5 failed RDP logons (`Logon_Type=10`) from `203.0.113.45` | 🟠 **Alert: `T1110.001` + `T1021.001`** |
| `09:06:12` | `WIN-WS01.corp.local` | `Temp\upd.exe` initiated outbound TCP to `198.51.100.77:4444` | 🟡 **Alert: `T1571`** |
| `09:07:02` | `WIN-DC01` | `temp_operator` created local account `svc_backdoor` | 🟠 **Alert: `T1136.001`** |
| `09:07:15` | `WIN-DC01` | `svc_iam_provision` created `jdoe` (approved provisioning) | ✅ **Filtered (Allowlisted)** |
| `09:08:00` | `WIN-DC01` | `temp_operator` added `CORP\svc_backdoor` to `Administrators` | 🔴 **Alert: `T1098`** |
| `09:09:00` | `WIN-WS05` | Single typo login (`alice`, `10.0.1.25`) | ✅ **Filtered (Benign)** |

---

## ⚡ Quick Start (Run Locally in 10 Seconds)

```bash
git clone https://github.com/bhanuteja05/Splunk-SOC-Detection-Labs.git
cd Splunk-SOC-Detection-Labs

# Run the detection engine on sample Windows & Sysmon telemetry
python scripts/simulate_detections.py

# Verify all 6 MITRE rules + benign false-positive filtering
python -m pytest -v
```

**Outputs generated:**
- `reports/alerts.json` — structured JSON alerts ready for SOAR / SIEM ingestion
- `reports/detection_report.html` — dark-mode SOC alert dashboard

### Using Inside Splunk Enterprise (Local Lab)
1. Install **Splunk Enterprise** (Free/Trial) and create indexes `windows` and `sysmon`.
2. Ingest `WinEventLog:Security` and `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational` (or upload `sample_logs/*.json` via *Settings → Add Data*).
3. Paste any query from `spl_queries/` into **Search & Reporting** and save high-confidence rules as **Correlation Alerts**.

---

## 📁 Repository Structure

```text
Splunk-SOC-Detection-Labs/
├── spl_queries/                  # 6 documented MITRE ATT&CK SPL queries
├── sample_logs/                  # Anonymized Windows Security & Sysmon JSON telemetry
├── scripts/
│   └── simulate_detections.py    # Local detection simulator & HTML/JSON report builder
├── reports/
│   ├── alerts.json               # Structured alert output
│   └── detection_report.html     # Dark-mode interactive alert summary
├── tests/
│   └── test_detections.py        # pytest regression checks (TP + FP filtering)
├── docs/screenshots/
│   └── detection_report.png      # Live report preview
└── README.md
```

---

## 👨‍💻 Author & Related Security Projects

**Vadlakonda Bhanu Teja** — B.Tech CSE (Cyber Security, 2027) · CompTIA CySA+, PenTest+, Security+, Network+ · AWS SAA · Quick Heal DFIR · Top 1% TryHackMe

- **[SentinelX](https://github.com/bhanuteja05/sentinelx-soc)** — Enterprise Wazuh SIEM + FastAPI + PostgreSQL 17 + Sigma/YARA (272 tests)
- **[ReconForge](https://github.com/bhanuteja05/ReconForge)** — Automated Attack Surface & AppSec Framework (SARIF 2.1.0)
- **[FinNova Cloud](https://github.com/bhanuteja05/FinNova-GRC-Compliance-Suite)** — ISO/IEC 27001:2022, NIST CSF 2.0, DPDP Act & CERT-In GRC Suite
- **Portfolio:** [my-portfolio-opal-ten-31.vercel.app](https://my-portfolio-opal-ten-31.vercel.app) · **LinkedIn:** [linkedin.com/in/bhanuteja007](https://www.linkedin.com/in/bhanuteja007/)
