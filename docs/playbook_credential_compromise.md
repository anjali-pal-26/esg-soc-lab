# Playbook PB-01 - Credential compromise of an ESG user leading to data theft

**Why this playbook:** it covers the most likely attack against the sustainability team. The ESG portal and the VPN face the internet and use passwords only, and the data (unreleased BRSR/ESG drafts, supplier scores, smart-meter data) is valuable before publication. Password guessing or credential stuffing followed by bulk download is the cheapest attack path, and it is the one seen in IR-2026-1118-01.

| | |
|---|---|
| **Triggers** | ESG-R01 (portal brute force), ESG-R06 (new country), ESG-R03 (bulk download), ESG-R04/R05 (RDP/SSH brute force), ESG-R12 (kill chain) |
| **ATT&CK** | T1110, T1078, T1133, T1213, T1021, T1041 |
| **Severity** | Medium (failed attempts only) → High (successful login) → Critical (data access, privilege change or exfiltration) |
| **Roles** | L1 SOC analyst (triage), L2 / IR lead (investigation, containment), IT admin (accounts, firewall), ESG data owner (impact), management / legal (notification) |
| **SLA** | Triage 15 min · contain a confirmed account takeover within 60 min |

---

## Phase 1 - Triage (L1, ≤ 15 min)

1. Open the alert in the **ESG SOC Dashboard** ▸ Alert queue. Note `rule_id`, `src`, `user`, `first_seen_ist`.
2. **Was the login successful?**
   - R01/R04/R05 descriptions say `SUCCESS afterwards at …` when it was.
   - Check directly:
     ```spl
     index=esg (clientip="<src>" OR src="<src>" OR IpAddress="<src>") ("/login" OR EventCode=4624 OR "Accepted" OR type=vpn)
     | table _time sourcetype user TargetUserName status result
     ```
3. **Is the source known?** Look up the IP in `allowlist_ips`, `geoip_lab` and threat intel (VirusTotal / AbuseIPDB). Look up the user in `user_baseline` and `travel_approvals`.
4. **Decide:**

| Situation | Verdict | Action |
|---|---|---|
| Failures only, internal IP, one user, < 20 tries | Benign (typo) | Close as FP, note in `alert_triage.csv` |
| New-country login, user confirms travel by **phone** (not email or chat) | Benign | Close as FP, add to `travel_approvals.csv` |
| Failures only, external IP | True positive, attempted | Block IP (Phase 3a), monitor the targeted account, go to Phase 5 |
| **Any successful login + any of: foreign IP, preceded by brute force, bulk download, new device, user denies it** | **True positive, compromise** | Raise to P1, page the IR lead, go to Phase 2 |

## Phase 2 - Scope the compromise (L2, ≤ 30 min)

Run the pivots in `docs/investigation_queries.md`:

1. **Everything the attacker IP did**, across all four sources (Step 1, Step 8).
2. **Where else the credential worked**: VPN, RDP, SSH, other apps (Steps 2–3).
3. **Data touched**: list documents downloaded or exported, with size (Step 1, second query). Tell the ESG data owner.
4. **Privilege changes**: 4720/4732/4728, new sudoers, new keys (R08/R09).
5. **Lateral movement and exfiltration**: internal SSH/RDP from compromised hosts, large outbound transfers (Steps 4–6).
6. Write the timeline as you go (start/end per activity, ATT&CK technique), using the table in the incident report template.

## Phase 3 - Contain (IR lead + IT, ≤ 60 min from confirmation)

Order matters: cut the attacker's access first, then preserve evidence, then isolate.

a. **Block attacker IPs** at fw-edge01, inbound and outbound. Automated (dry run first):
   ```
   python response/auto_respond.py --alerts <splunk_export.csv>            # review the plan
   python response/auto_respond.py --alerts <splunk_export.csv> --execute  # apply (asks for YES)
   ```
b. **Disable the account and kill its sessions**: `Disable-ADAccount <user>`; revoke VPN sessions and portal tokens; reset the password; reset MFA registration if any.
c. **Disable any attacker-created accounts** (`svc_backup2` in IR-2026-1118-01).
d. **Isolate hosts the attacker logged in to** (EDR network isolation). Do **not** power them off: memory holds the evidence.
e. **Stop the data path**: block server → internet egress for affected servers; block SERVERS → OT where it was used.
f. Rotate shared or service credentials the attacker could have seen (meteradmin, local admin via LAPS).

**Guardrails:** never block internal or allow-listed IPs and never disable protected or admin accounts automatically (the script enforces this). Get the IR lead's approval before isolating a production server during business hours.

## Phase 4 - Eradicate and recover

- Image disk and memory of affected hosts, then remove tools and persistence: services, scheduled tasks, Run keys, WMI, new local users, `authorized_keys`, cron.
- Rebuild from a gold image if administrator or root access was obtained (FS-ESG01 in this case).
- Restore data from a backup taken before the incident (01:30 nightly). Check the integrity of ESG drafts and meter data against the source systems.
- Re-enable the user only with **MFA enforced** and a new password; tell the user how it happened.
- Monitor all IOCs and the affected accounts for 30 days (saved search on the IOC list).

## Phase 5 - Notify and close

- **CERT-In**: report within 6 hours of noticing the incident (unauthorised access / data breach categories).
- **DPDP Act 2023**: DPO assesses whether personal data (e.g. household meter data) was involved, and the Board and affected persons are notified if required.
- **Business**: ESG lead, company secretary (unpublished disclosure drafts), assurance provider, affected suppliers.
- Write the incident report (`docs/incident_report.md` is the template). Record root cause and the detection gaps that need a new rule or tuning.
- Update `alert_triage.csv`, allow-lists and baselines. Review this playbook.

## Decision flow

```
Alert R01/R04/R05/R06/R03/R12
        │
        ▼
 Login successful? ──No──► External IP? ──Yes──► Block IP, watch account ──► close
        │                         └─No──► typo / known noise ──► FP, close
       Yes
        ▼
 Explained by user (phone call) / approved travel? ──Yes──► FP, update baseline
        │No
        ▼
  P1 COMPROMISE ─► Scope (Phase 2) ─► Contain (block IP, disable account,
                                       isolate hosts, stop egress)
                                    ─► Eradicate / recover ─► Notify ─► Lessons learned
```

## Automation (SOAR-style) mapping

| Step | Automated today | Tool |
|---|---|---|
| Enrich IP (geo, allow-list) | Yes | Splunk lookups `geoip_lab`, `allowlist_ips` |
| Correlate alerts into one incident | Yes | ESG-R12 / offline engine incident cluster |
| Block IP | Yes (approval gate) | `response/auto_respond.py` → New-NetFirewallRule / iptables |
| Disable account | Yes (approval gate) | `response/auto_respond.py` → Disable-LocalUser / Disable-ADAccount / usermod -L |
| Host isolation | No (manual) | EDR console |
| Ticket and notifications | No (manual) | Email / ticketing |

## Metrics for this playbook
MTTD (first event → alert), MTTA (alert → analyst picks it up), MTTC (confirmation → containment), number of FPs closed at triage, number of documents / MB exposed.
