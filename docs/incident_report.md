# Incident Response Report - IR-2026-1118-01

| | |
|---|---|
| **Organisation** | Sahyadri Components Pvt Ltd (fictional) - Sustainability / ESG team, Mumbai |
| **Incident** | Account takeover of `rahul.mehta`, theft of ESG disclosure drafts and smart-meter data |
| **Severity** | **Critical (P1)**: confidential pre-publication ESG data and OT data exfiltrated |
| **Status** | Contained (lab scenario) |
| **Detection date/time** | 2026-11-18 10:02 IST (first alert ESG-R02); kill-chain alert ESG-R12 raised for activity starting 10:21 |
| **Attack window** | 2026-11-18 10:02:11 – 11:33:20 IST (91 minutes) |
| **Prepared by** | SOC analyst (Anjali Pal) |
| **Time zone** | All times IST (UTC+05:30), from the SIEM (Splunk index `esg`) |

---

## 1. Executive summary

On 18 November 2026 an external attacker found the internet-facing ESG disclosure portal, guessed the password of sustainability analyst **rahul.mehta** (142 attempts in 8.5 minutes, no lockout), and downloaded **37 draft ESG documents plus a full report export (≈209 MB)**. These included unreleased BRSR drafts, Scope 3 inventories, TCFD scenarios and supplier ESG scores.

The same password worked on the **SSL-VPN**, which has no MFA. From the VPN the attacker reached the ESG file server **FS-ESG01** over RDP, ran an encoded PowerShell download cradle, created a hidden local administrator (`svc_backup2`) and launched an SSH password-guessing tool against the **smart-meter data gateway (meter-gw01)**. The tool found the password of the shared `meteradmin` account. That account can sudo to root without a password, so the attacker archived the meter data and configuration, pulled it back to FS-ESG01, and uploaded **480 MB to 198.51.100.23** over HTTPS. Finally they cleared the Windows Security log. The logs had already been forwarded to the SIEM, so every step is still visible.

The SOC detected **all 11 stages**: 13 true-positive alerts from 12 rules, plus 1 false positive (7.1 % of alerts). The full timeline was rebuilt to the minute.

**Business impact:** premature disclosure risk for BRSR / ESG reporting (SEBI listing obligations, assurance engagement with the external auditor), supplier confidentiality breaches, and exposure of smart-meter consumption data and gateway configuration (OT security risk).

## 2. Detection

| First seen | Rule | Severity | What fired |
|---|---|---|---|
| 10:02:13 | ESG-R02 Web recon | Medium | 239 HTTP 4xx across 22 paths from 203.0.113.66 (Nuclei scanner) |
| 10:21:05 | ESG-R01 Web brute force | High | 142 failed logins for rahul.mehta, then success at 10:29:41 |
| 10:21:05 | **ESG-R12 Kill-chain correlation** | **Critical** | rahul.mehta in 6 alerts / 5 tactics within 2 h |
| 10:29:41 | ESG-R06 New country | Medium | portal login for rahul.mehta from NL (baseline IN) |
| 10:31:44 | ESG-R03 Bulk download | High | 38 documents / 209.0 MB from 203.0.113.66 |
| 10:46:10 | ESG-R06 New country | Medium | VPN login for rahul.mehta from NL |
| 10:47:02 | ESG-R04 RDP brute force | High | 14 × 4625 for Administrator from 10.10.99.23 / DESKTOP-7Q3K1LM |
| 10:55:40 | ESG-R07 Suspicious PowerShell | High | `-nop -w hidden -enc`, `DownloadString`, `DownloadFile` |
| 11:03:27 | ESG-R08 Windows priv. escalation | Critical | svc_backup2 created + added to Administrators |
| 11:12:04 | ESG-R05 SSH brute force | High | 46 failures from 10.10.10.21, success as meteradmin 11:15:48 |
| 11:17:10 | ESG-R09 Linux sudo abuse | High | meteradmin sudo `tar czf /tmp/.m.tgz /var/lib/meterdata …` |
| 11:24:05 | ESG-R11 Large outbound | Critical | 480 MB 10.10.10.21 → 198.51.100.23:443 |
| 11:31:09 | ESG-R10 Log cleared | Critical | EventID 1102 by svc_backup2 on FS-ESG01 |
| 15:40:22 | ESG-R06 New country | Medium | **False positive**: kavita.nair VPN from Singapore (real trip, not registered) |

## 3. Timeline (accurate to the minute)

| # | Start | End | Stage | Evidence (log source) | MITRE ATT&CK |
|---|---|---|---|---|---|
| S1 | 10:02:11 | 10:06:29 | Reconnaissance: 260-request vulnerability scan of the ESG portal; `/swagger.json`, `/api/v1/docs` exposed | web, firewall | T1595.002 |
| S2 | 10:21:05 | 10:29:41 | 142 failed `POST /login` for rahul.mehta (python-requests), success 10:29:41 | web | T1110.001, T1078 |
| S3 | 10:31:20 | 10:44:55 | 37 draft documents downloaded + `reports/export?scope=all`: ≈209 MB | web, firewall | T1213 |
| S4 | 10:46:10 | 10:46:10 | SSL-VPN login as rahul.mehta from 203.0.113.66 (NL) → 10.10.99.23 | firewall (vpn) | T1133, T1078 |
| S5 | 10:47:02 | 10:52:13 | 14 failed RDP logons for Administrator, then RDP as rahul.mehta to FS-ESG01 | Windows 4625/4624, firewall | T1110.001, T1021.001 |
| S6 | 10:55:40 | 10:55:53 | Hidden encoded PowerShell; IEX DownloadString `a.ps1`; DownloadFile `sshbrute.exe` → `C:\Users\Public\svchost32.exe` (6.5 MB) | Windows 4688/4104, firewall | T1059.001, T1027, T1105 |
| S7 | 11:03:27 | 11:05:02 | Local account `svc_backup2` created, added to Administrators, used to log in with admin rights | Windows 4720/4732/4624/4672 | T1136.001, T1098, T1078.003 |
| S8 | 11:12:04 | 11:15:48 | 46 SSH failures from FS-ESG01 to meter-gw01 (meteradmin/root/admin), password login as meteradmin | linux auth, firewall | T1110.001, T1021.004 |
| S9 | 11:17:10 | 11:19:02 | `sudo id`; `sudo tar czf /tmp/.m.tgz /var/lib/meterdata /etc/meter-gw`; `sudo chmod 644` | linux auth (sudo) | T1548.003, T1560.001, T1005 |
| S10 | 11:22:14 | 11:27:40 | Archive pulled to FS-ESG01 over SSH (486 MB), uploaded to 198.51.100.23:443 in 4 sessions (480 MB) | linux auth, firewall | T1041 |
| S11 | 11:31:09 | 11:31:09 | Security event log cleared by svc_backup2 (VPN session ends 11:33:20) | Windows 1102, firewall | T1070.001 |

Dwell time from first contact to log clearing: **89 minutes**. From initial access (10:29:41) to exfiltration: **54 minutes**.

ATT&CK Navigator layer: `output/mitre_navigator_layer.json` (import it at https://mitre-attack.github.io/attack-navigator/).

## 4. Indicators of compromise

| Type | Value | Context |
|---|---|---|
| IPv4 | 203.0.113.66 | Attacker egress (NL): scan, brute force, portal session, VPN |
| IPv4 | 198.51.100.23 | Attacker tool server and exfiltration destination (HTTP 80 / HTTPS 443) |
| IPv4 (internal) | 10.10.99.23 | VPN address assigned to the attacker session |
| Hostname | DESKTOP-7Q3K1LM | Attacker RDP client name |
| Account | rahul.mehta | Compromised (password guessed) |
| Account | svc_backup2 (local, FS-ESG01) | Attacker-created administrator |
| Account | meteradmin (meter-gw01) | Compromised shared OT account |
| File | C:\Users\Public\svchost32.exe | SSH brute-force tool (masquerading name) |
| File | C:\Users\Public\pw.txt | Password list |
| URL | http://198.51.100.23/a.ps1, /t/sshbrute.exe | Stage-2 script and tool |
| File | /tmp/.m.tgz on meter-gw01 | Archive of /var/lib/meterdata and /etc/meter-gw |
| User agent | `Nuclei - Open-source project` / `python-requests/2.31.0` | Scanner / brute-force script |

## 5. Root causes

1. **No MFA** on the internet-facing ESG portal or the SSL-VPN, and one password shared across both.
2. **No account lockout or rate limiting** on the portal login (142 attempts allowed).
3. **Exposed API documentation** (`/swagger.json`, `/api/v1/docs`) and a bulk `export?scope=all` endpoint available to any analyst.
4. **Excess privilege**: rahul.mehta could create local admins on FS-ESG01 (member of an over-privileged file-admin group).
5. **Flat routing** from the server VLAN to the OT network (FS-ESG01 → meter-gw01:22 allowed).
6. **Weak OT account hygiene**: shared `meteradmin` with password authentication enabled and `NOPASSWD: ALL` sudo.
7. **No egress filtering** on servers: FS-ESG01 could reach arbitrary internet hosts on 80/443.

## 6. Response actions

**Containment (first 60 minutes)**
- Blocked 203.0.113.66 and 198.51.100.23 at fw-edge01, inbound and outbound (`response/auto_respond.py`, see §8).
- Disabled `rahul.mehta` (AD) and `svc_backup2` (local). Revoked rahul.mehta's VPN and portal sessions.
- Isolated FS-ESG01 from the network (EDR isolation / switch-port shutdown), keeping it powered on for memory capture.
- Blocked SERVERS → OT SSH at the firewall. Disabled password authentication on meter-gw01.

**Eradication**
- Captured memory and disk images of FS-ESG01; removed `svchost32.exe`, `pw.txt`, `svc_backup2`; hunted for persistence (services, scheduled tasks, Run keys, WMI subscriptions).
- On meter-gw01: removed `/tmp/.m.tgz`, rotated the `meteradmin` password and keys, removed `NOPASSWD`, reviewed `authorized_keys`, crontabs and `/etc/meter-gw` for changes. Validated meter data integrity against the head-end copy.
- Reset passwords of rahul.mehta, the local Administrator (LAPS) and the service accounts on FS-ESG01.

**Recovery**
- FS-ESG01 rebuilt from a known-good image, documents restored from the 01:30 backup and verified.
- MFA enforced on the VPN and the ESG portal before rahul.mehta's access was re-enabled.
- Monitoring raised for 30 days on all IOCs and on rahul.mehta / meteradmin activity.

**Notification and compliance (decisions for management and legal; listed for completeness)**
- CERT-In reporting within 6 hours of noticing the incident (CERT-In Directions, April 2022): unauthorised access and data exfiltration are reportable categories.
- Data Protection Officer review of personal data in the smart-meter data (consumption linked to sites/people) under the DPDP Act 2023.
- Inform the ESG assurance provider and the company secretary, because unreleased disclosure drafts were leaked.

## 7. Detection performance

| Metric | Result | Target |
|---|---|---|
| Attack stages detected | **11 / 11** | all |
| Alerts (tuned) | 14 (13 TP, 1 FP) | - |
| False-positive rate | **7.1 %** (naive rules: 62.9 %) | < 20 % |
| Timeline accuracy | **11 / 11 stages to the minute** | to the minute |
| Earliest alert evidence | 10:02:13 (second request of the scan) | - |
| Expected alert latency in production | 5–10 min (searches scheduled every 5 min over a 15-min lookback) | < 15 min |

**Gaps found:**
- The portal password guessing alerted (10:21) but nothing blocked it. An automatic IP block on R01 would have stopped the attack before initial access. This is now in the playbook.
- No EDR / process telemetry on meter-gw01, so only sudo commands are visible. Commands run inside a root shell would not be.
- The firewall logs sessions, not URLs or TLS SNI. A proxy log would show the upload destination name.

## 8. Lessons learned and recommendations

| # | Recommendation | Owner | Priority |
|---|---|---|---|
| 1 | Enforce MFA on SSL-VPN and the ESG portal (SSO + conditional access) | IT | Immediate |
| 2 | Portal login lockout / rate limit (5 failures → 15 min), CAPTCHA after 3 | App team | Immediate |
| 3 | Remove public `/swagger.json` and `/api/v1/docs`; restrict `export?scope=all` to the ESG lead | App team | High |
| 4 | Least privilege on FS-ESG01; LAPS for local admin; alert on any local account creation | IT | High |
| 5 | Segment OT: only the head-end may reach meter-gw01:22; key-only SSH; remove NOPASSWD | OT / IT | High |
| 6 | Server egress allow-list (proxy) for FS-ESG01 and other servers | Network | High |
| 7 | Auto-block on R01/R04/R05 with the guardrails in `auto_respond.py` | SOC | Medium |
| 8 | Deploy auditd/EDR on Linux servers and Sysmon on Windows servers | SOC | Medium |
| 9 | Travel registration process (the only FP was unregistered travel) | HR / SOC | Low |
