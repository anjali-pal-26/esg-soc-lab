# ESG Sustainability SOC: Detection & Response Lab

A mini security operations centre for the sustainability team of a fictional Mumbai manufacturer (**Sahyadri Components Pvt Ltd**). The team's logs come from servers, a firewall/VPN and the ESG disclosure web portal, and it is worried about attacks on **ESG disclosure drafts** and **smart-meter data**.

This project ingests **4 log sources (22,594 events)** into **Splunk** and detects a **hidden 11-stage attack** with **12 tuned detection rules**. It shows the results on a **SOC dashboard**, rebuilds the attack timeline to the minute with **MITRE ATT&CK** mapping, and answers with an **incident report**, a **playbook** and an **automated response script**.

| Requirement | Result | Where |
|---|---|---|
| ≥ 3 log sources incl. a dataset with a hidden multi-stage attack | 4 sources: Windows Security/PowerShell, Linux auth, Apache web, firewall/VPN | `data/logs/`, generator in `data/generator/` |
| ≥ 8 detection rules, tuned | 12 rules (11 + kill-chain correlation) | `splunk/esg_soc_app/default/macros.conf`, `docs/detection_rules.md` |
| All attack stages detected | **11 / 11** | `output/stage_coverage.json` |
| False positives < 20 % of alerts | **7.1 %** (1 of 14); untuned 62.9 % | `output/metrics.json` |
| Timeline accurate to the minute | **11 / 11 stages** | `output/attack_timeline.csv`, `output/timeline_accuracy.json` |
| SOC dashboard: alert counts, severity, top sources | Splunk dashboard + offline HTML dashboard | `esg_soc_dashboard.xml`, `output/soc_dashboard.html` |
| MITRE ATT&CK mapping | 20+ technique mappings across 11 tactics + Navigator layer | `docs/mitre_mapping.md`, `output/mitre_navigator_layer.json` |
| Incident report + playbook | IR-2026-1118-01, PB-01 | `docs/incident_report.md`, `docs/playbook_credential_compromise.md` |
| Stretch: automated response | Block IP / disable user with guardrails, dry-run, undo | `response/auto_respond.py` |
| Lab architecture diagram | SVG + PNG | `docs/images/lab_architecture.png` |
| Explain evasion of the best rule | R07 Suspicious PowerShell | `docs/evasion_analysis.md` |

![Lab architecture](docs/images/lab_architecture.png)

## Project report

📄 **[ESG_SOC_Project_Report_Anjali_Pal.docx](docs/ESG_SOC_Project_Report_Anjali_Pal.docx)**: the full 22-page report (architecture, workflow, detection engineering, dashboard, investigation, incident report, playbook, automation, evasion analysis, results).

## Workflow

![Project workflow](docs/images/workflow.png)

| Phase | What happens | Key artefacts |
|---|---|---|
| 1. Generate data | A seeded generator writes one day of logs for 41 users and 8 hosts: normal business activity, realistic noise and an 11-stage attack (~3 % of events) | `data/generator/`, `data/logs/` |
| 2. Ingest | A Splunk app defines the index, sourcetypes, IST timestamp parsing, field extractions and lookups; one script loads all four files | `splunk/esg_soc_app/`, `splunk/load_data.ps1` |
| 3. Detect | 12 detections written as SPL macros with one common output schema; a saved search per rule plus a master search | `macros.conf`, `savedsearches.conf` |
| 4. Tune | Each naive rule is run, every false positive traced to its cause and fixed with thresholds, allow-lists, baselines or admin context. FP rate 62.9 % → 7.1 % with no detection lost | `lookups/*.csv`, `output/metrics.json` |
| 5. Monitor | The SOC dashboard shows alert counts, severity, top sources and users, ATT&CK coverage, timelines and the alert queue | `esg_soc_dashboard.xml` |
| 6. Investigate | Start at the kill-chain alert, pivot on each IOC across all sources, rebuild the timeline to the minute and map it to ATT&CK | `docs/investigation_queries.md`, `output/attack_timeline.csv` |
| 7. Respond | Incident report, playbook for the most likely attack, automated IP block / account disable with guardrails | `docs/incident_report.md`, `docs/playbook_credential_compromise.md`, `response/auto_respond.py` |
| 8. Improve | Evasion analysis of the best rule and hardening backlog | `docs/evasion_analysis.md` |

## Screenshots

**SOC dashboard overview**: 14 alerts, severity split, FP rate 7.1 %, 11/11 stages detected
![Dashboard overview](docs/screenshots/06_dashboard_overview.png)

**Tuning: false positives per rule, naive vs tuned (22 → 1)**
![Tuning comparison](docs/screenshots/15_tuning_fp_comparison.png)

**Detection results (tuned rules)**: every alert, TP/FP verdict, stage coverage and timeline accuracy
![Engine results](docs/screenshots/03_engine_naive_vs_tuned.png)

**The hidden attack in the raw logs**: one excerpt per source
![Raw log samples](docs/screenshots/02_raw_log_samples.png)

<details>
<summary><b>More screenshots</b> (top sources, top users, event volume, alert queue, stage coverage, timeline, response)</summary>

![Top sources](docs/screenshots/09_top_sources.png)
![Top users](docs/screenshots/10_top_users.png)
![Event volume](docs/screenshots/11_event_volume.png)
![Alert queue](docs/screenshots/12_alert_queue.png)
![Stage coverage](docs/screenshots/13_stage_coverage.png)
![Attack timeline](docs/screenshots/14_attack_timeline.png)
![Naive rules](docs/screenshots/04_naive_summary.png)
![Automated response dry run](docs/screenshots/05_auto_respond_dryrun.png)
![Dataset generation](docs/screenshots/01_generate_dataset.png)

</details>

> Screenshots above are from the offline engine (`detection/engine/soc_engine.py`), which runs the same 12 rules as the Splunk app. Splunk UI screenshots go in `docs/screenshots/splunk/` (list in Step 8).

---

## Project layout

```
esg-soc-lab/
├── data/
│   ├── generator/generate_dataset.py   # builds the dataset (deterministic, seed 1118)
│   ├── logs/                           # windows_security.json, linux_auth.log, web_access.log, firewall.log
│   └── answer_key/answer_key.json      # attack stages + IOCs - DO NOT open before investigating
├── splunk/
│   ├── esg_soc_app/                    # Splunk app: index, parsing, lookups, 25 macros, saved searches, dashboard
│   ├── load_data.ps1 / load_data.sh    # one-command data load
│   └── inputs.conf.example             # continuous monitoring / forwarder alternative
├── detection/engine/soc_engine.py      # offline engine: same rules in Python, scoring, timeline, HTML dashboard
├── response/auto_respond.py            # automated response (stretch)
├── docs/                               # project report (.docx), detection rules, investigation queries, IR report,
│                                       # playbook, MITRE, evasion, diagrams, screenshots
├── tools/show_samples.py               # prints attack-related sample lines from each log
└── output/                             # results from the engine + screenshots
```

Requirements: **Python 3.9+** (standard library only) and **Splunk Enterprise 9.x**, which runs as the 60-day trial and can then switch to the Free licence. Tested layout for Windows 10/11 with VS Code; Linux/macOS commands are given too.

---

# Step-by-step deployment

## Step 1 - Get the project onto your machine

1. Unzip `esg-soc-lab.zip` to **`C:\esg-soc-lab`** (short path, no spaces).
2. Open the folder in VS Code (File ▸ Open Folder) and open a terminal (Ctrl + `).
3. Check Python:
   ```powershell
   python --version        # 3.9 or newer
   ```

## Step 2 - (Optional) regenerate the dataset

The logs are already in `data/logs/`. Regenerating gives byte-identical output because the seed is fixed:

```powershell
python data\generator\generate_dataset.py
```
Expected counts: windows_security.json **3019**, linux_auth.log **931**, web_access.log **7981**, firewall.log **10663** (total **22594**).

## Step 3 - Run the offline engine (validates everything before Splunk)

```powershell
python detection\engine\soc_engine.py --compare
```

Expected end of output:
```
=== TUNED rules ===
Alerts: 14
True positives: 13   False positives: 1   FP rate: 7.1%   (target < 20%)
Attack stages detected: 11 / 11
Timeline accurate to the minute: 11 / 11 stages
```
Open `output\soc_dashboard.html` in a browser. This is the offline dashboard, and your Splunk results must match it. To practise the investigation without spoilers, run `python detection\engine\soc_engine.py --no-score` (does not read the answer key).

## Step 4 - Install Splunk

1. Create a free account at **splunk.com** and download **Splunk Enterprise for Windows (.msi)**.
2. Run the installer → accept the licence → choose **Local System** → set an admin **username and password** (write them down).
3. When it finishes, open **http://localhost:8000** and log in.
4. Licence: a new install runs as a 60-day **Enterprise trial** (alerts and scheduling work). Later you can switch to **Free** (Settings ▸ Licensing ▸ Change licence group ▸ Free; 500 MB/day). This lab uses ~6 MB. On Free, the saved searches and the dashboard still work, but scheduled alerts do not.
5. **Set your time zone to IST**: top-right your name ▸ **Preferences** ▸ Time zone ▸ **(GMT+05:30) Asia/Kolkata** ▸ Apply. All the expected times in this README assume IST.

Linux alternative: `tar xzf splunk-9.*.tgz -C /opt && /opt/splunk/bin/splunk start --accept-license`.

## Step 5 - Install the ESG SOC app

1. Copy the folder `splunk\esg_soc_app` to `C:\Program Files\Splunk\etc\apps\` (run Explorer or the terminal as Administrator):
   ```powershell
   Copy-Item -Recurse C:\esg-soc-lab\splunk\esg_soc_app "C:\Program Files\Splunk\etc\apps\"
   ```
2. Restart Splunk:
   ```powershell
   & "C:\Program Files\Splunk\bin\splunk.exe" restart
   ```
3. In Splunk Web you now have an app called **ESG SOC Lab** (Apps menu). The app creates the indexes **`esg`** and **`esg_alerts`**. Check them at Settings ▸ Indexes.

What the app contains:

| File | Purpose |
|---|---|
| `indexes.conf` | indexes `esg` (raw logs) and `esg_alerts` (optional alert store / response log) |
| `props.conf` | sourcetypes `esg:winsec`, `esg:linux_auth`, `esg:web`, `esg:firewall`, `esg:response`: line breaking, IST timestamps, field extractions |
| `transforms.conf` + `lookups/*.csv` | allow-list, lab GeoIP, user country baseline, travel approvals, admin lists, privileged groups, triage verdicts |
| `macros.conf` | the 12 rules (+ naive versions) and the master search |
| `savedsearches.conf` | one saved search per rule, `ESG - 00 All Detections (tuned)`, `ESG - 99 … (naive)`, data validation |
| `data/ui/views/esg_soc_dashboard.xml` | the SOC dashboard |

## Step 6 - Load the logs

Open **PowerShell as Administrator** in `C:\esg-soc-lab`:

```powershell
powershell -ExecutionPolicy Bypass -File .\splunk\load_data.ps1 -Password 'YourSplunkAdminPassword'
```
(`-User` defaults to `admin`; add `-SplunkHome "D:\Splunk"` if installed elsewhere. Linux: `./splunk/load_data.sh admin 'password' /opt/splunk`.)

Manual alternative: Settings ▸ Add Data ▸ Upload, once per file. Select the sourcetype from the table below (type it into the sourcetype box) and the index **esg**.

| File | Sourcetype |
|---|---|
| data/logs/windows_security.json | `esg:winsec` |
| data/logs/linux_auth.log | `esg:linux_auth` |
| data/logs/web_access.log | `esg:web` |
| data/logs/firewall.log | `esg:firewall` |

**Validate the load** (time picker **All time**). Run the saved search *ESG - 97 Event counts by source* or:
```spl
index=esg | stats count min(_time) AS first max(_time) AS last BY sourcetype
| eval first=strftime(first,"%F %T"), last=strftime(last,"%F %T")
```
Expected: `esg:firewall 10663`, `esg:web 7981`, `esg:winsec 3019`, `esg:linux_auth 931`, all between `2026-11-18 00:00` and `23:59`. If the counts are right but the times are shifted, fix the time zone (Step 4.5). If a count is higher, a file was loaded twice: run `| delete` as a user with the `can_delete` role, or delete the index and reload.

Spot-check the field extractions:
```spl
index=esg sourcetype="esg:web" | head 5 | table clientip user method uri_path status bytes useragent
index=esg sourcetype="esg:linux_auth" "Failed password" | head 5 | table dest_host user src
index=esg sourcetype="esg:winsec" EventCode=4625 | head 5 | table Computer TargetUserName IpAddress LogonType
index=esg sourcetype="esg:firewall" type=vpn | table _time user src src_country assigned_ip
```

## Step 7 - Run the detections

Open the app **ESG SOC Lab** ▸ **Detections** menu (or Settings ▸ Searches, reports and alerts, filter "ESG"):

1. Run **ESG - 00 All Detections (tuned)**. You should get **14 rows**. Compare them with `output\alerts_tuned.csv`.
2. Run each rule on its own (ESG-R01 … ESG-R11) to show it working. Run them with **All time**.
3. Run **ESG - 99 All Detections (naive, before tuning)**. You should get 35 rows. That before/after pair is your tuning evidence.

Expected tuned alerts (IST):

| First seen | Rule | Sev | Detail |
|---|---|---|---|
| 10:02:13 | R02 | medium | 239 4xx from 203.0.113.66 (Nuclei) |
| 10:21:05 | R01 | high | 142 failed logins → success 10:29:41 as rahul.mehta |
| 10:21:05 | R12 | critical | rahul.mehta: 6 alerts, 5 tactics |
| 10:29:41 | R06 | medium | web login from NL |
| 10:31:44 | R03 | high | 38 docs / 209 MB |
| 10:46:10 | R06 | medium | VPN login from NL |
| 10:47:02 | R04 | high | 14 failed RDP for Administrator |
| 10:55:40 | R07 | high | encoded PowerShell download cradle |
| 11:03:27 | R08 | critical | svc_backup2 created + Administrators |
| 11:12:04 | R05 | high | 46 SSH failures → meteradmin |
| 11:17:10 | R09 | high | meteradmin sudo tar of meter data |
| 11:24:05 | R11 | critical | 480 MB to 198.51.100.23 |
| 11:31:09 | R10 | critical | Security log cleared |
| 15:40:22 | R06 | medium | kavita.nair from SG (**false positive**) |

## Step 8 - Open the dashboard and take the screenshots

ESG SOC Lab ▸ **ESG Sustainability SOC Dashboard** (the app's default view). The first load runs every detection, so give it 10–30 s.

Screenshots to deliver (save in `docs\screenshots\splunk\`; Windows: Win + Shift + S):
1. `01_dashboard_overview.png`: tiles (14 alerts, 4 critical, 6 high, FP rate 7.1 %, sources) + severity and rule charts
2. `02_top_sources_users_mitre.png`: top sources, top users, MITRE coverage
3. `03_alerts_over_time.png`: alerts timeline and log volume / auth-failure charts
4. `04_alert_queue.png`: the alert table with TP/FP verdicts
5. `05_timeline_query.png`: result of the Step 7 timeline query in `docs/investigation_queries.md`
6. `06_naive_vs_tuned.png`: the two master searches side by side (35 vs 14)
7. `07_auto_respond_dryrun.png`: terminal output of Step 10

Offline screenshots are already in `docs/screenshots/` (from the engine and the HTML dashboard).

## Step 9 - Investigate and rebuild the timeline

Follow **`docs/investigation_queries.md`** step by step: start from the R12 alert, then pivot on 203.0.113.66 → VPN → 10.10.99.23 → FS-ESG01 → 198.51.100.23 → meter-gw01. Step 7 there is a single query that produces the whole timeline. Compare your result with `output/attack_timeline.csv`. Only then open `data/answer_key/answer_key.json` to score yourself.

To view the ATT&CK mapping: go to https://mitre-attack.github.io/attack-navigator/ ▸ Open Existing Layer ▸ Upload from local ▸ `output/mitre_navigator_layer.json`.

## Step 10 - Automated response (stretch)

1. Export the alerts from Splunk: run *ESG - 00 All Detections (tuned)* ▸ Export ▸ CSV ▸ save as `C:\esg-soc-lab\output\splunk_alerts.csv`. You can also use the engine's `output\alerts_tuned.csv`.
2. **Dry run.** This prints the plan and changes nothing:
   ```powershell
   python response\auto_respond.py --alerts output\splunk_alerts.csv
   ```
   Expected: block 203.0.113.66 and 198.51.100.23, disable rahul.mehta and svc_backup2. It skips the internal IP 10.10.10.21 ("isolate the host instead") and the triaged false positive.
3. **Real run, on a lab VM or your own PC only** (PowerShell as Administrator). Create a throw-away local user first, so the disable step has something to act on:
   ```powershell
   New-LocalUser -Name svc_backup2 -NoPassword
   python response\auto_respond.py --alerts output\splunk_alerts.csv --execute
   # type YES when asked. The commands for accounts that don't exist locally (rahul.mehta) just fail, and that failure is logged
   Get-NetFirewallRule -DisplayName "ESG-SOC-Block-*" | Select DisplayName, Direction, Action
   Get-LocalUser svc_backup2      # Enabled = False
   ```
4. **Roll back:**
   ```powershell
   python response\auto_respond.py --undo --execute
   Remove-LocalUser svc_backup2
   ```
5. Optional: send the action log to Splunk. Settings ▸ Add Data ▸ Upload `output\response_actions.jsonl`, sourcetype `esg:response`, index `esg_alerts`.

Production note: in Splunk Enterprise, set the rule saved searches to run every 5 minutes (comments at the top of `savedsearches.conf`). Trigger the script from a webhook or SOAR playbook, and keep the approval gate for disabling accounts.

## Step 11 - Publish to GitHub

```powershell
cd C:\esg-soc-lab
git init
git add .
git commit -m "ESG sustainability SOC detection & response lab"
git branch -M main
git remote add origin https://github.com/anjali-pal-26/esg-soc-lab.git
git push -u origin main
```
Create the empty repository `esg-soc-lab` on GitHub first. Add your Splunk screenshots to `docs/screenshots/splunk/` and push them with `git add docs/screenshots/splunk && git commit -m "Add Splunk screenshots" && git push`.

---

## Using Wazuh or ELK instead of Splunk

The dataset and the rule logic are platform-neutral: the logic is written in plain language in `docs/detection_rules.md`.
- **ELK**: ingest with Filebeat (`filestream` inputs, one per file), parse with an ingest pipeline (grok for web/linux, `json` for Windows, `kv` for firewall). Rebuild the rules as Kibana detection rules: threshold rules for R01/R02/R04/R05/R11, KQL/EQL query rules for R07–R10, a new-terms rule for R06.
- **Wazuh**: custom decoders for the four formats and rules with `frequency`/`timeframe` for the brute-force rules. Wazuh *active response* can replace `auto_respond.py` for IP blocking (`firewall-drop`).

## Interview cheat-sheet

- **Why these sources?** They cover each stage of the kill chain: web = recon, credential access and collection on the portal; firewall/VPN = remote access and exfiltration; Windows = execution, persistence and privilege; Linux = lateral movement into OT and sudo abuse.
- **How did you get FP < 20 %?** Tuning by evidence: human-sized thresholds, breadth conditions, allow-lists with an owner and a ticket, per-user baselines, admin context, two-condition exclusions. Result: 62.9 % → 7.1 % with no detection lost.
- **The remaining FP?** Unregistered travel. It is kept deliberately: a foreign login should always be confirmed with the user by phone. The fix is a process (travel registration), not a weaker rule.
- **Best rule and its evasion?** R07: see `docs/evasion_analysis.md`. Defence in depth: ten other rules still catch the attack.
- **What would you add next?** MFA plus lockout (prevention); Sysmon and auditd telemetry; per-user behavioural baselines for downloads; host and IP correlation in R12; SOAR integration.

*All names, companies and events are fictional. External IPs come from the RFC 5737 documentation ranges.*
