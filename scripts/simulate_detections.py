"""Local SPL detection simulator: evaluates all 6 MITRE-mapped rules on sample logs."""
from __future__ import annotations

import html
import ipaddress
import json
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SAMPLE_DIR = ROOT / "sample_logs"
REPORT_DIR = ROOT / "reports"

STANDARD_PORTS = {53, 80, 123, 443, 445, 587, 993, 3389}
SUSPICIOUS_PS_TOKENS = (
    "-enc", "-encodedcommand", "-w hidden", "-windowstyle hidden",
    "downloadstring", "invoke-expression", "iex", "frombase64string", "bypass",
)
PRIV_GROUPS = (
    "administrators", "domain admins", "enterprise admins",
    "backup operators", "remote desktop users", "account operators",
)


def _is_private_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        rfc1918 = (
            ipaddress.ip_network("10.0.0.0/8"),
            ipaddress.ip_network("172.16.0.0/12"),
            ipaddress.ip_network("192.168.0.0/16"),
            ipaddress.ip_network("127.0.0.0/8"),
        )
        return any(addr in net for net in rfc1918)
    except ValueError:
        return False


def run_detections() -> list[dict]:
    win = json.loads((SAMPLE_DIR / "windows_security_sample.json").read_text(encoding="utf-8"))
    sysmon = json.loads((SAMPLE_DIR / "sysmon_sample.json").read_text(encoding="utf-8"))
    alerts: list[dict] = []

    # 1. Brute-force logins (4625, >= 5)
    bf: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for e in win:
        if e.get("EventCode") == 4625:
            bf[(e["host"], e["Source_Network_Address"])].append(e)
    for (host, src_ip), evts in bf.items():
        if len(evts) >= 5:
            users = sorted({x["Account_Name"] for x in evts})
            alerts.append({
                "rule": "01_brute_force_logins.spl",
                "title": "Brute-Force Login Attempts",
                "mitre": "T1110.001",
                "severity": "HIGH",
                "host": host,
                "evidence": f"src_ip={src_ip}, failed_attempts={len(evts)}, users={users}",
            })

    # 2. Suspicious PowerShell (Sysmon 1)
    for e in sysmon:
        if e.get("EventCode") == 1 and "powershell" in e.get("Image", "").lower():
            cmd = e.get("CommandLine", "").lower()
            if any(tok in cmd for tok in SUSPICIOUS_PS_TOKENS):
                alerts.append({
                    "rule": "02_suspicious_powershell.spl",
                    "title": "Suspicious Encoded/Hidden PowerShell",
                    "mitre": "T1059.001",
                    "severity": "CRITICAL",
                    "host": e["Computer"],
                    "evidence": f"user={e['User']}, parent={e['ParentImage']}, cmd={e['CommandLine'][:85]}...",
                })

    # 3. Unauthorized Local User Creation (4720, excluding svc_iam_provision)
    for e in win:
        if e.get("EventCode") == 4720 and e.get("Subject_Account_Name") not in ("svc_iam_provision", "SCCM_Account"):
            alerts.append({
                "rule": "03_new_user_creation.spl",
                "title": "Unauthorized Local User Account Created",
                "mitre": "T1136.001",
                "severity": "HIGH",
                "host": e["host"],
                "evidence": f"creator={e['Subject_Account_Name']}, new_user={e['Target_Account_Name']}",
            })

    # 4. Privileged Group Escalation (4728/4732/4756)
    for e in win:
        if e.get("EventCode") in (4728, 4732, 4756):
            g = e.get("Group_Name", "")
            if any(pg in g.lower() for pg in PRIV_GROUPS):
                alerts.append({
                    "rule": "04_privilege_escalation_groups.spl",
                    "title": "Privileged Group Membership Escalation",
                    "mitre": "T1098",
                    "severity": "CRITICAL",
                    "host": e["host"],
                    "evidence": f"actor={e['Subject_Account_Name']}, group={g}, member={e['Member_Name']}",
                })

    # 5. Rare Outbound Non-Standard Ports (Sysmon 3)
    for e in sysmon:
        if e.get("EventCode") == 3 and str(e.get("Initiated", "")).lower() == "true":
            port = int(e.get("DestinationPort", 0))
            dst_ip = e.get("DestinationIp", "")
            if port not in STANDARD_PORTS and not _is_private_ip(dst_ip):
                alerts.append({
                    "rule": "05_rare_port_connections.spl",
                    "title": "Outbound Connection to Rare Non-Standard Port",
                    "mitre": "T1571",
                    "severity": "MEDIUM",
                    "host": e["Computer"],
                    "evidence": f"dst={dst_ip}:{port}, image={e['Image']}",
                })

    # 6. Failed RDP Bursts (4625, Logon_Type=10, >= 5)
    rdp: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for e in win:
        if e.get("EventCode") == 4625 and e.get("Logon_Type") == 10:
            rdp[(e["host"], e["Source_Network_Address"])].append(e)
    for (host, src_ip), evts in rdp.items():
        if len(evts) >= 5:
            alerts.append({
                "rule": "06_failed_rdp_bursts.spl",
                "title": "Failed RDP Brute-Force Burst",
                "mitre": "T1021.001",
                "severity": "HIGH",
                "host": host,
                "evidence": f"src_ip={src_ip}, rdp_failures={len(evts)}",
            })

    return alerts


def write_reports(alerts: list[dict]) -> None:
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    (REPORT_DIR / "alerts.json").write_text(json.dumps(alerts, indent=2), encoding="utf-8")

    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0}
    for a in alerts:
        counts[a["severity"]] = counts.get(a["severity"], 0) + 1

    rows = []
    for a in alerts:
        sev = a["severity"]
        color = {"CRITICAL": "#ef4444", "HIGH": "#f97316", "MEDIUM": "#eab308"}.get(sev, "#94a3b8")
        rows.append(
            f"<tr>"
            f"<td><span class='badge' style='background:{color}'>{sev}</span></td>"
            f"<td><strong>{html.escape(a['title'])}</strong><br><small>{html.escape(a['rule'])}</small></td>"
            f"<td><code>{html.escape(a['mitre'])}</code></td>"
            f"<td>{html.escape(a['host'])}</td>"
            f"<td><code>{html.escape(a['evidence'])}</code></td>"
            f"</tr>"
        )

    doc = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><title>Splunk SOC Detection Lab Report</title>
<style>
  body {{ font-family: 'Segoe UI', Arial, sans-serif; background: #0f172a; color: #f8fafc; margin: 0; padding: 28px; }}
  h1 {{ margin: 0 0 6px; font-size: 24px; }}
  .sub {{ color: #94a3b8; margin-bottom: 20px; font-size: 14px; }}
  .cards {{ display: flex; gap: 14px; margin-bottom: 22px; }}
  .card {{ flex: 1; background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 14px 18px; }}
  .num {{ font-size: 28px; font-weight: 800; }}
  table {{ width: 100%; border-collapse: collapse; background: #1e293b; border-radius: 10px; overflow: hidden; }}
  th, td {{ padding: 12px 14px; text-align: left; border-bottom: 1px solid #334155; font-size: 13px; vertical-align: top; }}
  th {{ background: #020617; color: #cbd5e1; text-transform: uppercase; font-size: 11px; letter-spacing: 0.6px; }}
  code {{ color: #38bdf8; font-family: Consolas, monospace; font-size: 12px; }}
  small {{ color: #94a3b8; }}
  .badge {{ color: #020617; font-weight: 800; font-size: 11px; padding: 3px 8px; border-radius: 999px; }}
</style></head><body>
  <h1>Splunk SOC Detection Engineering Lab — Alert Report</h1>
  <div class="sub">MITRE ATT&amp;CK Mapped Windows Security &amp; Sysmon Telemetry Simulation · 6 Active Rules</div>
  <div class="cards">
    <div class="card"><div>Total Alerts Triggered</div><div class="num" style="color:#38bdf8">{len(alerts)}</div></div>
    <div class="card"><div>Critical</div><div class="num" style="color:#ef4444">{counts['CRITICAL']}</div></div>
    <div class="card"><div>High</div><div class="num" style="color:#f97316">{counts['HIGH']}</div></div>
    <div class="card"><div>Medium</div><div class="num" style="color:#eab308">{counts['MEDIUM']}</div></div>
  </div>
  <table><thead><tr><th>Severity</th><th>Detection Rule</th><th>MITRE</th><th>Host</th><th>Evidence</th></tr></thead>
  <tbody>{''.join(rows)}</tbody></table>
</body></html>"""
    (REPORT_DIR / "detection_report.html").write_text(doc, encoding="utf-8")


if __name__ == "__main__":
    found = run_detections()
    write_reports(found)
    print(f"TRIGGERED {len(found)} ALERTS -> reports/alerts.json & reports/detection_report.html")
    for a in found:
        print(f"  [{a['severity']}] {a['mitre']} | {a['title']} ({a['host']})")
