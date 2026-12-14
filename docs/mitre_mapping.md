# MITRE ATT&CK mapping - IR-2026-1118-01

Every attack step is mapped to an ATT&CK Enterprise technique, the evidence that shows it, and the rule that detected it. An importable layer for the ATT&CK Navigator is in `output/mitre_navigator_layer.json` (Navigator ▸ Open Existing Layer ▸ Upload from local).

| Stage | Time (IST) | Tactic | Technique | Evidence | Detected by |
|---|---|---|---|---|---|
| S1 | 10:02–10:06 | Reconnaissance | **T1595.002** Active Scanning: Vulnerability Scanning | 260 requests, Nuclei UA, 4xx on `/.env`, `/.git/config`, `/actuator/env` … | ESG-R02 |
| S2 | 10:21–10:29 | Credential Access | **T1110.001** Brute Force: Password Guessing | 142 × `POST /login` 401 for rahul.mehta | ESG-R01 |
| S2 | 10:29 | Initial Access / Defense Evasion | **T1078** Valid Accounts | `POST /login` 302 from NL IP | ESG-R06, ESG-R01 (success note) |
| S3 | 10:31–10:44 | Collection | **T1213** Data from Information Repositories | 37 `/api/v1/disclosures/*/download` + `reports/export?scope=all`, 209 MB | ESG-R03 |
| S4 | 10:46 | Initial Access / Persistence | **T1133** External Remote Services (+T1078) | VPN login rahul.mehta from 203.0.113.66 (NL) | ESG-R06 |
| S5 | 10:47–10:49 | Credential Access | **T1110.001** Password Guessing | 14 × 4625 type 10, Administrator, DESKTOP-7Q3K1LM | ESG-R04 |
| S5 | 10:52 | Lateral Movement | **T1021.001** Remote Services: RDP | 4624 type 10 rahul.mehta from 10.10.99.23 | timeline / R12 |
| S6 | 10:55 | Execution | **T1059.001** Command and Scripting Interpreter: PowerShell | 4688 + 4104 | ESG-R07 |
| S6 | 10:55 | Defense Evasion | **T1027** Obfuscated Files or Information | `-enc` base64 UTF-16LE command, `-w hidden` | ESG-R07 |
| S6 | 10:55 | Command and Control | **T1105** Ingress Tool Transfer | DownloadString `a.ps1`, DownloadFile `sshbrute.exe`; firewall 6.5 MB from 198.51.100.23:80 | ESG-R07 |
| S6 | 10:55 | Defense Evasion | T1036.005 Masquerading (tool saved as `svchost32.exe` in `C:\Users\Public`) | 4104 text | ESG-R07 (context) |
| S7 | 11:03 | Persistence | **T1136.001** Create Account: Local Account | 4720 svc_backup2 | ESG-R08 |
| S7 | 11:03 | Persistence / Privilege Escalation | **T1098** Account Manipulation | 4732 svc_backup2 → Administrators | ESG-R08 |
| S7 | 11:05 | Privilege Escalation | **T1078.003** Valid Accounts: Local Accounts | 4624 + 4672 svc_backup2 | timeline |
| S8 | 11:12–11:15 | Credential Access | **T1110.001** Password Guessing | 46 × `Failed password` on meter-gw01 from 10.10.10.21 | ESG-R05 |
| S8 | 11:15 | Lateral Movement | **T1021.004** Remote Services: SSH | `Accepted password for meteradmin` | ESG-R05 (success note) |
| S9 | 11:17–11:19 | Privilege Escalation | **T1548.003** Abuse Elevation Control: Sudo | sudo as root by meteradmin | ESG-R09 |
| S9 | 11:18 | Collection | **T1560.001** Archive Collected Data: Archive via Utility; **T1005** Data from Local System | `tar czf /tmp/.m.tgz /var/lib/meterdata /etc/meter-gw` | ESG-R09 |
| S10 | 11:22 | Collection | T1074.002 Data Staged: Remote Data Staging | 486 MB pulled to FS-ESG01 over SSH | timeline |
| S10 | 11:24–11:27 | Exfiltration | **T1041** Exfiltration Over C2 Channel | 4 × 120 MB HTTPS to 198.51.100.23 (also the tool server) | ESG-R11 |
| S11 | 11:31 | Defense Evasion | **T1070.001** Indicator Removal: Clear Windows Event Logs | EventID 1102 by svc_backup2 | ESG-R10 |
| all | 10:21–11:03 | multiple | kill-chain correlation | rahul.mehta in 6 alerts / 5 tactics | ESG-R12 |

**Tactics covered:** Reconnaissance, Initial Access, Execution, Persistence, Privilege Escalation, Defense Evasion, Credential Access, Lateral Movement, Collection, Command and Control, Exfiltration (11 of the 14 Enterprise tactics).

Why T1041 and not T1048: the upload went to the same server that delivered the tooling (198.51.100.23), so it was the attacker's established C2 channel. If the data had gone to an unrelated destination over a different protocol (e.g. FTP or DNS), T1048 would fit better.
