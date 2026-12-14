# Detection rules

Twelve rules: eleven on raw logs plus one correlation rule. Each rule is a Splunk **macro** in `splunk/esg_soc_app/default/macros.conf`, so the saved search, the master search and the dashboard all run exactly the same SPL. The offline engine (`detection/engine/soc_engine.py`) implements the same logic in Python.

Every rule outputs the same fields: `_time, first_seen_ist, last_seen_ist, rule_id, rule_name, severity, mitre_tactic, mitre_technique, src, user, dest, event_count, description`.

## Results summary

| Rule | Name | Severity | ATT&CK | Naive → tuned (TP / FP) |
|---|---|---|---|---|
| ESG-R01 | Web portal brute-force login | High | T1110.001 Password Guessing (T1110.003 spraying if many users) | 1 TP / 1 FP → 1 TP / 0 FP |
| ESG-R02 | Web vulnerability scan / reconnaissance | Medium | T1595.002 Vulnerability Scanning | 1 TP / 1 FP → 1 TP / 0 FP |
| ESG-R03 | Unusual bulk download of ESG documents | High | T1213 Data from Information Repositories | 1 TP / 2 FP → 1 TP / 0 FP |
| ESG-R04 | Windows / RDP brute-force logon | High | T1110.001 Password Guessing | 1 TP / 1 FP → 1 TP / 0 FP |
| ESG-R05 | Linux SSH brute-force | High | T1110.001 Password Guessing | 1 TP / 1 FP → 1 TP / 0 FP |
| ESG-R06 | Login from new country | Medium | T1078 Valid Accounts | 2 TP / 5 FP → 2 TP / 1 FP |
| ESG-R07 | Suspicious PowerShell | High | T1059.001 PowerShell | 1 TP / 6 FP → 1 TP / 0 FP |
| ESG-R08 | Windows privilege escalation - account / admin group change | Critical | T1136.001 Create Local Account | 1 TP / 1 FP → 1 TP / 0 FP |
| ESG-R09 | Linux sudo privilege abuse | High | T1548.003 Sudo and Sudo Caching | 1 TP / 2 FP → 1 TP / 0 FP |
| ESG-R10 | Security audit log cleared | Critical | T1070.001 Clear Windows Event Logs | 1 TP / 0 FP |
| ESG-R11 | Large outbound transfer to unapproved destination | Critical | T1041 Exfiltration Over C2 Channel (T1048 if other protocol) | 1 TP / 2 FP → 1 TP / 0 FP |
| ESG-R12 | Multi-stage attack correlation | Critical | Kill-chain correlation | 1 TP / 0 FP |

**Totals:** naive = 35 alerts, 22 false positives (**62.9 %**). Tuned = 14 alerts, 1 false positive (**7.1 %**, target < 20 %). All 11 attack stages are detected in both modes, so the tuning removed noise without losing coverage.

How FP rate is measured: an alert is a true positive if it names an attacker-controlled IP or account (`data/answer_key/answer_key.json`) inside the attack window; everything else is a false positive. In Splunk, the same verdicts live in `lookups/alert_triage.csv` and drive the dashboard's FP-rate tile.

## Tuning techniques used

1. **Thresholds sized to human behaviour**: people mistype a password 1–6 times; tools try dozens (R01, R04, R05).
2. **Breadth and not only volume**: a scanner hits many *distinct* paths; a broken link hits one (R02).
3. **Allow-lists with an owner and a reason** (`allowlist_ips.csv`): authorised scanner, backup server, cloud backup, SaaS. Each entry carries a change/contract ticket, so it can be reviewed.
4. **Baselines**: user → usual countries (`user_baseline.csv`), approved travel (`travel_approvals.csv`).
5. **Context for privileged actions**: who is an admin (`windows_admins`, `linux_admins`), which groups are privileged (`privileged_groups`).
6. **Narrow, two-condition exclusions**: SCCM is excluded only when parent = CcmExec.exe **and** user = SYSTEM. A single-condition exclusion (e.g. any `-EncodedCommand`) would be an evasion path.
7. **Right grouping key**: R03 groups by user **and** source IP, so a stolen account's download is not diluted by the real user's normal activity.

## ESG-R01 - Web portal brute-force login

| | |
|---|---|
| Severity | High |
| MITRE tactic | Credential Access |
| MITRE technique | T1110.001 Password Guessing (T1110.003 spraying if many users) |
| Macro | `esg_r01_web_bruteforce` |
| Result | 1 TP / 1 FP → 1 TP / 0 FP |

**Logic:** ≥20 failed `POST /login` (HTTP 401) from one IP in a 5-minute window. Reports whether the same IP then logged in successfully.

**Tuning:** Naive: ≥5 failures / 10 min → fired on sneha.joshi (6 typos after a password reset). Tuned: threshold raised to 20 / 5 min (humans rarely exceed 6), allow-list for the authorised scanner.

```spl
index=esg sourcetype="esg:web" method=POST uri_path="/login" status=401
| bin span=5m _time AS window
| stats count AS failures values(user) AS target_users min(_time) AS first_seen max(_time) AS last_seen BY window clientip
| where failures>=20
| lookup allowlist_ips cidr AS clientip OUTPUT reason AS allow_reason
| where isnull(allow_reason)
| stats sum(failures) AS event_count values(target_users) AS user min(first_seen) AS first_seen max(last_seen) AS last_seen BY clientip
| join type=left clientip [search index=esg sourcetype="esg:web" method=POST uri_path="/login" status=302 | stats latest(_time) AS success_time latest(user) AS success_user BY clientip]
| eval src=clientip, dest="esg-web01", user=mvjoin(user,","), rule_id="ESG-R01", rule_name="Web portal brute-force login", severity="high", mitre_tactic="Credential Access", mitre_technique="T1110.001 Password Guessing"
| eval description=event_count." failed portal logins from ".src." against ".user.if(isnotnull(success_time),". SUCCESS afterwards at ".strftime(success_time,"%H:%M:%S")." as ".success_user,"")
| `esg_alert_fields`
```

## ESG-R02 - Web vulnerability scan / reconnaissance

| | |
|---|---|
| Severity | Medium |
| MITRE tactic | Reconnaissance |
| MITRE technique | T1595.002 Vulnerability Scanning |
| Macro | `esg_r02_web_recon` |
| Result | 1 TP / 1 FP → 1 TP / 0 FP |

**Logic:** ≥30 HTTP 4xx responses AND ≥15 distinct URL paths from one IP in 5 minutes (breadth = scanner, not a broken link).

**Tuning:** Naive: ≥10 4xx / 10 min → fired on the authorised Qualys scan (10.10.5.50, 02:10). Tuned: distinct-path condition + `allowlist_ips` (change ticket CHG-2291).

```spl
index=esg sourcetype="esg:web" status>=400 status<500
| bin span=5m _time AS window
| stats count AS errors dc(uri_path) AS paths values(useragent) AS ua min(_time) AS first_seen max(_time) AS last_seen BY window clientip
| where errors>=30 AND paths>=15
| lookup allowlist_ips cidr AS clientip OUTPUT reason AS allow_reason
| where isnull(allow_reason)
| stats sum(errors) AS event_count max(paths) AS paths values(ua) AS ua min(first_seen) AS first_seen max(last_seen) AS last_seen BY clientip
| eval src=clientip, dest="esg-web01", user="", rule_id="ESG-R02", rule_name="Web vulnerability scan / reconnaissance", severity="medium", mitre_tactic="Reconnaissance", mitre_technique="T1595.002 Vulnerability Scanning"
| eval description=event_count." HTTP 4xx responses (up to ".paths." distinct paths per 5 min) from ".src." UA: ".substr(mvjoin(ua,"; "),1,120)
| `esg_alert_fields`
```

## ESG-R03 - Unusual bulk download of ESG documents

| | |
|---|---|
| Severity | High |
| MITRE tactic | Collection |
| MITRE technique | T1213 Data from Information Repositories |
| Macro | `esg_r03_bulk_download` |
| Result | 1 TP / 2 FP → 1 TP / 0 FP |

**Logic:** Per user + source IP in a 30-minute window: >100 MB OR ≥20 distinct documents downloaded/exported from the ESG portal.

**Tuning:** Naive: >25 MB / hour → fired on the nightly svc_esgbackup export and the external auditor (35 MB). Tuned: higher volume OR document-count threshold, backup server allow-listed, keyed by user AND IP so the attacker's session is separated from rahul's own normal downloads.

```spl
index=esg sourcetype="esg:web" method=GET status=200 (uri_path="/api/v1/disclosures/*/download" OR uri_path="/api/v1/reports/export")
| bin span=30m _time AS window
| stats sum(bytes) AS bytes dc(uri_path) AS docs count AS requests min(_time) AS first_seen max(_time) AS last_seen BY window user clientip
| where bytes>104857600 OR docs>=20
| lookup allowlist_ips cidr AS clientip OUTPUT reason AS allow_reason
| where isnull(allow_reason)
| stats sum(bytes) AS bytes sum(docs) AS docs sum(requests) AS event_count min(first_seen) AS first_seen max(last_seen) AS last_seen BY user clientip
| eval src=clientip, dest="esg-web01", mb=round(bytes/1048576,1), rule_id="ESG-R03", rule_name="Unusual bulk download of ESG documents", severity="high", mitre_tactic="Collection", mitre_technique="T1213 Data from Information Repositories"
| eval description=user." downloaded ".docs." documents / ".mb." MB from ".src
| `esg_alert_fields`
```

## ESG-R04 - Windows / RDP brute-force logon

| | |
|---|---|
| Severity | High |
| MITRE tactic | Credential Access |
| MITRE technique | T1110.001 Password Guessing |
| Macro | `esg_r04_win_bruteforce` |
| Result | 1 TP / 1 FP → 1 TP / 0 FP |

**Logic:** ≥10 EventID 4625 from one source IP against one computer in 5 minutes.

**Tuning:** Naive: ≥5 failures per user / 10 min → fired on vikram.desai (caps-lock, 6 local failures). Tuned: keyed by source IP + target host, threshold 10.

```spl
index=esg sourcetype="esg:winsec" EventCode=4625
| eval src=coalesce(IpAddress,"-")
| bin span=5m _time AS window
| stats count AS failures values(TargetUserName) AS users values(src) AS srcs values(WorkstationName) AS wks values(LogonType) AS ltype min(_time) AS first_seen max(_time) AS last_seen BY window src Computer
| where failures>=10
| stats sum(failures) AS event_count values(users) AS user values(srcs) AS src values(wks) AS wks values(ltype) AS ltype min(first_seen) AS first_seen max(last_seen) AS last_seen BY src Computer
| eval dest=Computer, user=mvjoin(user,","), src=mvjoin(src,","), rule_id="ESG-R04", rule_name="Windows / RDP brute-force logon", severity="high", mitre_tactic="Credential Access", mitre_technique="T1110.001 Password Guessing"
| eval description=event_count." failed logons (type ".mvjoin(ltype,",").") on ".dest." for ".user." from ".src." / ".mvjoin(wks,",")
| `esg_alert_fields`
```

## ESG-R05 - Linux SSH brute-force

| | |
|---|---|
| Severity | High |
| MITRE tactic | Credential Access |
| MITRE technique | T1110.001 Password Guessing |
| Macro | `esg_r05_ssh_bruteforce` |
| Result | 1 TP / 1 FP → 1 TP / 0 FP |

**Logic:** ≥8 `Failed password` lines from one source to one host in 5 minutes; reports a following `Accepted password`.

**Tuning:** Naive: ≥3 / 10 min → fired on the OT engineer's 3 typos. Tuned: threshold 8 / 5 min.

```spl
index=esg sourcetype="esg:linux_auth" "Failed password"
| bin span=5m _time AS window
| stats count AS failures values(user) AS users min(_time) AS first_seen max(_time) AS last_seen BY window src dest_host
| where failures>=8
| stats sum(failures) AS event_count values(users) AS user min(first_seen) AS first_seen max(last_seen) AS last_seen BY src dest_host
| join type=left src dest_host [search index=esg sourcetype="esg:linux_auth" "Accepted password" | stats min(_time) AS success_time earliest(user) AS success_user BY src dest_host]
| eval dest=dest_host, user=mvjoin(user,","), rule_id="ESG-R05", rule_name="Linux SSH brute-force", severity="high", mitre_tactic="Credential Access", mitre_technique="T1110.001 Password Guessing"
| eval description=event_count." failed SSH logins on ".dest." from ".src." for ".user.if(isnotnull(success_time),". SUCCESS at ".strftime(success_time,"%H:%M:%S")." as ".success_user,"")
| `esg_alert_fields`
```

## ESG-R06 - Login from new country

| | |
|---|---|
| Severity | Medium |
| MITRE tactic | Initial Access |
| MITRE technique | T1078 Valid Accounts, T1133 External Remote Services |
| Macro | `esg_r06_new_location` |
| Result | 2 TP / 5 FP → 2 TP / 1 FP |

**Logic:** Successful VPN or portal login from a country (VPN `src_country`, or `geoip_lab` lookup) that is not in the user's `user_baseline`, and not covered by `travel_approvals`.

**Tuning:** Naive: every external login → fired on priya.shah (home, IN), the auditor (IN) and the IT admin (IN). Tuned: per-user country baseline + travel approvals. The one remaining FP is kavita.nair in Singapore: genuine travel that was never registered. It is kept on purpose: an unregistered foreign login SHOULD be confirmed by a human.

```spl
(index=esg sourcetype="esg:firewall" type=vpn event=login result=success) OR (index=esg sourcetype="esg:web" method=POST uri_path="/login" status=302)
| eval src=coalesce(src, clientip), channel=if(sourcetype=="esg:web","web-portal","vpn")
| lookup geoip_lab cidr AS src OUTPUT country AS geo_country
| eval src_country=coalesce(src_country, geo_country, "UNKNOWN")
| where src_country!="INTERNAL"
| lookup user_baseline user OUTPUT known_countries
| where isnull(known_countries) OR isnull(mvfind(split(known_countries,";"), "^".src_country."$"))
| lookup travel_approvals user OUTPUT approved_country
| where isnull(approved_country) OR approved_country!=src_country
| eval known_countries=coalesce(known_countries,"none")
| stats count AS event_count min(_time) AS first_seen max(_time) AS last_seen values(src) AS src BY user src_country channel known_countries
| eval dest=channel, src=mvjoin(src,","), rule_id="ESG-R06", rule_name="Login from new country", severity="medium", mitre_tactic="Initial Access", mitre_technique="T1078 Valid Accounts / T1133 External Remote Services"
| eval description=channel." login for ".user." from ".src." (".src_country."); baseline countries: ".known_countries
| `esg_alert_fields`
```

## ESG-R07 - Suspicious PowerShell

| | |
|---|---|
| Severity | High |
| MITRE tactic | Execution |
| MITRE technique | T1059.001 PowerShell, T1027 Obfuscated Files, T1105 Ingress Tool Transfer |
| Macro | `esg_r07_powershell` |
| Result | 1 TP / 6 FP → 1 TP / 0 FP |

**Logic:** EventID 4104 script blocks or 4688 powershell.exe command lines matching encoded commands, `IEX`, `DownloadString/DownloadFile`, `Net.WebClient`, `-w hidden`, `-nop`, `Bypass`, `FromBase64String`.

**Tuning:** Naive: fired hourly on 6 hosts for the SCCM compliance scan (`-EncodedCommand` from CcmExec.exe as SYSTEM). Tuned: exclude 4688 only when parent is `CcmExec.exe` AND user is SYSTEM. The 4104 for the same SCCM job still gets inspected, and it decodes to a harmless `Get-WmiObject`, so nothing is hidden by the exclusion.

```spl
index=esg sourcetype="esg:winsec" (EventCode=4104 OR (EventCode=4688 NewProcessName="*powershell.exe"))
| eval cmd=coalesce(ScriptBlockText, CommandLine)
| regex cmd="(?i)(-enc(odedcommand)?\s|frombase64string|\biex\b|invoke-expression|downloadstring|downloadfile|net\.webclient|-w(indowstyle)?\s+hidden|-nop\b|bypass)"
| where NOT (EventCode=4688 AND match(ParentProcessName,"(?i)ccmexec\.exe$") AND SubjectUserName="SYSTEM")
| bin span=30m _time AS window
| stats count AS hits values(cmd) AS samples min(_time) AS first_seen max(_time) AS last_seen BY window Computer SubjectUserName
| stats sum(hits) AS event_count values(samples) AS samples min(first_seen) AS first_seen max(last_seen) AS last_seen BY Computer SubjectUserName
| eval dest=Computer, user=SubjectUserName, src="", rule_id="ESG-R07", rule_name="Suspicious PowerShell", severity="high", mitre_tactic="Execution", mitre_technique="T1059.001 PowerShell / T1027 / T1105"
| eval description=event_count." suspicious PowerShell events on ".dest." by ".user.", e.g. ".substr(mvindex(samples,0),1,140)
| `esg_alert_fields`
```

## ESG-R08 - Windows privilege escalation - account / admin group change

| | |
|---|---|
| Severity | Critical |
| MITRE tactic | Persistence / Privilege Escalation |
| MITRE technique | T1136.001 Create Local Account, T1098 Account Manipulation |
| Macro | `esg_r08_win_privesc` |
| Result | 1 TP / 1 FP → 1 TP / 0 FP |

**Logic:** EventID 4728/4732/4756 adding a member to a group in `privileged_groups`, or 4720 account creation by someone who is not in `windows_admins`.

**Tuning:** Naive: every 4720/47xx → fired on the IT admin creating new joiner nikhil.bose in ESG-Readers. Tuned: privileged groups only + approved creators.

```spl
index=esg sourcetype="esg:winsec" EventCode IN (4720,4728,4732,4756)
| lookup windows_admins user AS SubjectUserName OUTPUT role AS actor_role
| lookup privileged_groups group AS GroupName OUTPUT tier
| where (EventCode=4720 AND isnull(actor_role)) OR (EventCode!=4720 AND isnotnull(tier))
| eval action=if(EventCode=4720,"created account ".TargetUserName,"added ".MemberName." to ".GroupName)
| bin span=30m _time AS window
| stats count AS n values(action) AS actions min(_time) AS first_seen max(_time) AS last_seen BY window Computer SubjectUserName
| stats sum(n) AS event_count values(actions) AS actions min(first_seen) AS first_seen max(last_seen) AS last_seen BY Computer SubjectUserName
| eval dest=Computer, user=SubjectUserName, src="", rule_id="ESG-R08", rule_name="Windows privilege escalation - account / admin group change", severity="critical", mitre_tactic="Persistence", mitre_technique="T1136.001 Create Local Account / T1098 Account Manipulation"
| eval description=user." on ".dest.": ".mvjoin(actions,"; ")
| `esg_alert_fields`
```

## ESG-R09 - Linux sudo privilege abuse

| | |
|---|---|
| Severity | High |
| MITRE tactic | Privilege Escalation |
| MITRE technique | T1548.003 Sudo and Sudo Caching, T1560.001 Archive via Utility |
| Macro | `esg_r09_linux_privesc` |
| Result | 1 TP / 2 FP → 1 TP / 0 FP |

**Logic:** sudo by an account not in `linux_admins`, OR any sudo command matching shells, `su`, tar of `/var/lib/meterdata` or `/etc`, chmod into `/tmp`, `/etc/shadow`, `useradd`, `visudo`, `nc`, `curl | sh`.

**Tuning:** Naive: every sudo → fired on the IT admin and OT engineer's routine `systemctl`. Tuned: admin list + suspicious-command regex (admins still alert on dangerous commands).

```spl
index=esg sourcetype="esg:linux_auth" process=sudo "COMMAND="
| lookup linux_admins user AS sudo_user OUTPUT role AS admin_role
| eval suspicious=if(match(command,"(?i)(/bin/(ba|z|da)?sh\b|/bin/su\b|tar .*(/var/lib/meterdata|/etc/)|chmod .*(777|\+s|/tmp/)|/etc/shadow|useradd|visudo|\bnc\b|curl .*\|)"),1,0)
| where isnull(admin_role) OR suspicious=1
| bin span=30m _time AS window
| stats count AS n values(command) AS cmds min(_time) AS first_seen max(_time) AS last_seen BY window dest_host sudo_user
| stats sum(n) AS event_count values(cmds) AS cmds min(first_seen) AS first_seen max(last_seen) AS last_seen BY dest_host sudo_user
| eval dest=dest_host, user=sudo_user, src="", rule_id="ESG-R09", rule_name="Linux sudo privilege abuse", severity="high", mitre_tactic="Privilege Escalation", mitre_technique="T1548.003 Sudo / T1560.001"
| eval description=user." ran ".event_count." root command(s) via sudo on ".dest.": ".substr(mvjoin(cmds," | "),1,200)
| `esg_alert_fields`
```

## ESG-R10 - Security audit log cleared

| | |
|---|---|
| Severity | Critical |
| MITRE tactic | Defense Evasion |
| MITRE technique | T1070.001 Clear Windows Event Logs |
| Macro | `esg_r10_log_cleared` |
| Result | 1 TP / 0 FP |

**Logic:** EventID 1102 (Security log cleared) or 104 (System log cleared). No tuning needed: this should never happen outside a change window.

**Tuning:** No noise in the dataset.

```spl
index=esg sourcetype="esg:winsec" EventCode IN (1102,104)
| eval first_seen=_time, last_seen=_time, event_count=1, dest=Computer, user=SubjectUserName, src="", rule_id="ESG-R10", rule_name="Security audit log cleared", severity="critical", mitre_tactic="Defense Evasion", mitre_technique="T1070.001 Clear Windows Event Logs"
| eval description="Security log cleared on ".dest." by ".user
| `esg_alert_fields`
```

## ESG-R11 - Large outbound transfer to unapproved destination

| | |
|---|---|
| Severity | Critical |
| MITRE tactic | Exfiltration |
| MITRE technique | T1041 Exfiltration Over C2 Channel (T1048 if other protocol) |
| Macro | `esg_r11_large_outbound` |
| Result | 1 TP / 2 FP → 1 TP / 0 FP |

**Logic:** >100 MB sent from one internal source to one external destination in 15 minutes (firewall `bytes_out`).

**Tuning:** Naive: fired on the 6 GB nightly cloud backup and a 150 MB SaaS upload. Tuned: approved destinations in `allowlist_ips`.

```spl
index=esg sourcetype="esg:firewall" type=traffic action=allow NOT dst="10.*"
| bin span=15m _time AS window
| stats sum(bytes_out) AS bytes_out count AS sessions values(dport) AS dport min(_time) AS first_seen max(_time) AS last_seen BY window src dst
| where bytes_out>104857600
| lookup allowlist_ips cidr AS dst OUTPUT reason AS allow_reason
| where isnull(allow_reason)
| stats sum(bytes_out) AS bytes_out sum(sessions) AS event_count values(dport) AS dport min(first_seen) AS first_seen max(last_seen) AS last_seen BY src dst
| lookup geoip_lab cidr AS dst OUTPUT country AS dst_country
| eval dest=dst, user="", mb=round(bytes_out/1048576,1), rule_id="ESG-R11", rule_name="Large outbound transfer to unapproved destination", severity="critical", mitre_tactic="Exfiltration", mitre_technique="T1041 Exfiltration Over C2 Channel"
| eval description=mb." MB sent from ".src." to ".dst.":".mvjoin(dport,",")." (geo ".coalesce(dst_country,"UNKNOWN").") in ".event_count." sessions"
| `esg_alert_fields`
```

## ESG-R12 - Multi-stage attack correlation

| | |
|---|---|
| Severity | Critical |
| MITRE tactic | Multiple |
| MITRE technique | Kill-chain correlation |
| Macro | `esg_r12_correlation` |
| Result | 1 TP / 0 FP |

**Logic:** Runs over the output of R01–R11: one user appearing in alerts from ≥3 different ATT&CK tactics within 2 hours.

**Tuning:** Inherits tuning from the other rules.

```spl
appendpipe [ where rule_id!="ESG-R12"
| eval u=split(user,",")
| mvexpand u
| where isnotnull(u) AND u!=""
| stats dc(mitre_tactic) AS tactics count AS event_count values(rule_id) AS rules min(_time) AS first_seen max(_time) AS last_seen BY u
| where tactics>=3 AND (last_seen-first_seen)<=7200
| eval user=u, src="", dest="", rule_id="ESG-R12", rule_name="Multi-stage attack correlation (3+ tactics, one user)", severity="critical", mitre_tactic="Multiple", mitre_technique="Kill-chain correlation"
| eval description=user." linked to ".event_count." alerts across ".tactics." tactics within 2h: ".mvjoin(rules,", ")
| `esg_alert_fields` ]
```

## Master search

`ESG - 00 All Detections (tuned)` = `` `esg_all_detections` ``:

```spl
`esg_r01_web_bruteforce`
| append [search `esg_r02_web_recon`]
| append [search `esg_r03_bulk_download`]
| append [search `esg_r04_win_bruteforce`]
| append [search `esg_r05_ssh_bruteforce`]
| append [search `esg_r06_new_location`]
| append [search `esg_r07_powershell`]
| append [search `esg_r08_win_privesc`]
| append [search `esg_r09_linux_privesc`]
| append [search `esg_r10_log_cleared`]
| append [search `esg_r11_large_outbound`]
| `esg_r12_correlation`
| sort 0 _time
```
