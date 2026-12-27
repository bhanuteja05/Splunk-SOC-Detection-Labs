# Splunk SOC Detection Engineering Lab

![Status](https://img.shields.io/badge/Status-Portfolio_Lab-0EA5E9?style=flat-square)
![Platform](https://img.shields.io/badge/Platform-Splunk_Enterprise_(Local)-000000?style=flat-square&logo=splunk&logoColor=white)
![Framework](https://img.shields.io/badge/Framework-MITRE_ATT%26CK-DC2626?style=flat-square)

A local, hands-on **Splunk SPL detection engineering lab** focused on triaging Windows Security Event Logs and Sysmon telemetry. Contains **6 production-style SPL detection queries** mapped to **MITRE ATT&CK** techniques, complete with false-positive tuning guidance and triage checklists.

> **Environment:** Dell G15 (5520) · Windows 11 + Kali Linux (VMware isolated lab) · Splunk Enterprise Free / Trial local instance ingesting Windows Security & Sysmon sample datasets.

---

## Architecture

```mermaid
flowchart LR
    Win["Windows Event Logs<br/>(4624, 4625, 4672, 4720, 4732)"] --> UF["Splunk Universal Forwarder /<br/>Sample EVTX & JSON Ingest"]
    Sysmon["Sysmon Telemetry<br/>(Event IDs 1, 3, 22)"] --> UF
    UF --> Idx["Splunk Local Index<br/>(index=windows / sysmon)"]
    Idx --> SPL["6 SPL Detection Queries<br/>(MITRE ATT&CK Mapped)"]
    SPL --> Alert["Triage Table &<br/>SOC Escalation Notes"]
```

---

## Detection Rules Matrix (MITRE ATT&CK Mapped)

| # | Query File | Detection Objective | Log Source / Event ID | MITRE ATT&CK | Severity |
| :-: | :--- | :--- | :--- | :--- | :-: |
| 1 | [`01_brute_force_logins.spl`](spl_queries/01_brute_force_logins.spl) | Repeated failed login bursts (≥5 in 5m) | Windows Security `4625` | `T1110.001` Password Guessing | High |
| 2 | [`02_suspicious_powershell.spl`](spl_queries/02_suspicious_powershell.spl) | Encoded / hidden / download-cradle PowerShell | Sysmon `1` / Security `4688` | `T1059.001` PowerShell | Critical |
| 3 | [`03_new_user_creation.spl`](spl_queries/03_new_user_creation.spl) | Unauthorized local account creation | Windows Security `4720` | `T1136.001` Local Account | High |
| 4 | [`04_privilege_escalation_groups.spl`](spl_queries/04_privilege_escalation_groups.spl) | Additions to privileged admin groups | Windows Security `4728 / 4732 / 4756` | `T1098` Account Manipulation | Critical |
| 5 | [`05_rare_port_connections.spl`](spl_queries/05_rare_port_connections.spl) | Outbound connections to rare non-standard ports | Sysmon `3` (Network Connect) | `T1571` Non-Standard Port | Medium |
| 6 | [`06_failed_rdp_bursts.spl`](spl_queries/06_failed_rdp_bursts.spl) | Failed RDP LogonType 10 bursts + source IP | Windows Security `4625` (LogonType `10`) | `T1110` / `T1021.001` RDP | High |

---

## Live Alert Report Preview

![Splunk SOC Detection Lab Alert Report](docs/screenshots/detection_report.png)

## Quick Setup & Run Local Simulator
```bash
python scripts/simulate_detections.py
python -m pytest -v
```
Generates `reports/alerts.json` and `reports/detection_report.html` across realistic anonymized Windows Security & Sysmon attack/benign telemetry (`sample_logs/`).

### Run Inside Splunk Enterprise (Local Lab)
1. Install **Splunk Enterprise** locally (Free/Trial) and create indexes `windows` and `sysmon`.
2. Ingest sample Windows Security (`WinEventLog:Security`) and Sysmon (`XmlWinEventLog:Microsoft-Windows-Sysmon/Operational`) datasets (e.g., Attack Range / Mordor / local VMware Windows lab).
3. Copy any query from `spl_queries/` into **Search & Reporting**, adjust the time window (e.g., `Last 24 hours`), and validate output fields.
4. Save high-confidence queries as **Correlation Alerts** with the documented false-positive exclusions.

## Screenshots *(Add Local Lab Captures Here)*
- `docs/screenshots/01_splunk_bruteforce_results.png` — *Placeholder: Event 4625 brute-force spike table*
- `docs/screenshots/02_splunk_powershell_alert.png` — *Placeholder: Sysmon Event 1 `-EncodedCommand` detection*
- `docs/screenshots/03_splunk_rdp_burst.png` — *Placeholder: LogonType 10 RDP burst breakdown*

---

## Exact Interview-Ready Resume Bullets (Strictly Lab-Scoped)
- Designed a local **Splunk SPL detection engineering lab** analyzing Windows Security Event Logs (`4625`, `4672`, `4720`, `4732`) and Sysmon telemetry (`Event ID 1, 3`).
- Authored **6 documented SPL correlation queries** detecting brute-force logins, encoded PowerShell execution, local account creation, privileged group escalation, rare outbound ports, and failed RDP bursts mapped to **MITRE ATT&CK** (`T1110.001`, `T1059.001`, `T1136.001`, `T1098`, `T1571`, `T1021.001`).
- Documented false-positive tuning criteria and SOC triage checklists for each detection rule.
