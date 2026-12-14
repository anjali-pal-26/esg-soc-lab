#!/usr/bin/env python3
"""
ESG SOC Lab - automated response (stretch goal)
==============================================

Reads alerts (CSV exported from the Splunk dashboard / saved search, or the
offline engine's output/alerts_tuned.csv) and applies a response policy:

  * BLOCK IP      - external source/destination IPs in high/critical alerts
                    (R01 brute force, R02 recon, R06 new-country login,
                    R11 exfiltration destination)
  * DISABLE USER  - accounts in critical alerts that show account takeover or
                    persistence (R08 rogue admin, R10 log clearing, R12 kill chain)

Safety guardrails (a response script must never become the outage):
  * DRY-RUN by default: prints the exact commands and logs them, changes nothing
  * never blocks internal (10/8, 172.16/12, 192.168/16), loopback or allow-listed IPs
  * never disables protected accounts (Administrator, krbtgt, IT admins, service accounts)
  * every action is written to output/response_actions.jsonl (ingest into Splunk
    index esg_alerts, sourcetype esg:response) with a matching UNDO command
  * --execute requires an explicit --yes or an interactive confirmation

Usage:
  python response/auto_respond.py                                  # dry run on output/alerts_tuned.csv
  python response/auto_respond.py --alerts my_splunk_export.csv    # dry run on a Splunk export
  python response/auto_respond.py --platform linux                 # show iptables/usermod commands
  python response/auto_respond.py --execute --yes                  # really do it (lab VM only, run as Administrator)
  python response/auto_respond.py --undo                           # print/execute the rollback commands
"""
import argparse
import csv
import ipaddress
import json
import os
import platform
import subprocess
import sys
from datetime import datetime, timedelta, timezone

IST = timezone(timedelta(hours=5, minutes=30))
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
LOOKUPS = os.path.join(ROOT, "splunk", "esg_soc_app", "lookups")
LOG = os.path.join(ROOT, "output", "response_actions.jsonl")

BLOCK_IP_RULES = {"ESG-R01", "ESG-R02", "ESG-R06", "ESG-R11"}
DISABLE_USER_RULES = {"ESG-R08", "ESG-R10", "ESG-R12"}
PROTECTED_USERS = {"administrator", "krbtgt", "system", "svc_esgbackup", "svc_sccm"}
PRIVATE_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")]


def load_allowlist():
    nets = []
    with open(os.path.join(LOOKUPS, "allowlist_ips.csv"), encoding="utf-8") as f:
        for r in csv.DictReader(f):
            nets.append(ipaddress.ip_network(r["cidr"]))
    admins = set()
    for name in ("windows_admins.csv", "linux_admins.csv"):
        with open(os.path.join(LOOKUPS, name), encoding="utf-8") as f:
            admins |= {r["user"].lower() for r in csv.DictReader(f)}
    return nets, admins


def triaged_fp():
    """Alerts the analyst already marked false positive are never acted on."""
    path = os.path.join(LOOKUPS, "alert_triage.csv")
    fps = set()
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            for r in csv.DictReader(f):
                if r["verdict"] == "FP":
                    fps.add((r["rule_id"], r["first_seen_ist"]))
    return fps


def ip_ok_to_block(ip, allow):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False, "not an IP"
    if any(a in n for n in PRIVATE_NETS):
        return False, "internal address - isolate the host instead"
    if any(a in n for n in allow):
        return False, "allow-listed"
    return True, ""


def commands(action, target, plat):
    if action == "block_ip":
        if plat == "windows":
            name = "ESG-SOC-Block-%s" % target
            return ([["powershell", "-NoProfile", "-Command",
                      "New-NetFirewallRule -DisplayName '%s-In' -Direction Inbound -RemoteAddress %s -Action Block; "
                      "New-NetFirewallRule -DisplayName '%s-Out' -Direction Outbound -RemoteAddress %s -Action Block" % (name, target, name, target)]],
                    [["powershell", "-NoProfile", "-Command", "Remove-NetFirewallRule -DisplayName '%s-In','%s-Out'" % (name, name)]])
        return ([["iptables", "-I", "INPUT", "-s", target, "-j", "DROP"], ["iptables", "-I", "OUTPUT", "-d", target, "-j", "DROP"]],
                [["iptables", "-D", "INPUT", "-s", target, "-j", "DROP"], ["iptables", "-D", "OUTPUT", "-d", target, "-j", "DROP"]])
    if action == "disable_user":
        if plat == "windows":
            # Local account (lab). In a domain use: Disable-ADAccount -Identity <user>
            return ([["powershell", "-NoProfile", "-Command", "Disable-LocalUser -Name '%s'" % target]],
                    [["powershell", "-NoProfile", "-Command", "Enable-LocalUser -Name '%s'" % target]])
        return ([["usermod", "-L", target], ["chage", "-E", "0", target]],
                [["usermod", "-U", target], ["chage", "-E", "-1", target]])
    raise ValueError(action)


def plan(alert_rows, allow, admins, fps):
    actions, skipped, seen = [], [], set()
    for a in alert_rows:
        rid = a.get("rule_id", "")
        sev = a.get("severity", "")
        first = a.get("first_seen") or a.get("first_seen_ist", "")
        if (rid, first) in fps:
            skipped.append((rid, first, "triaged as false positive"))
            continue
        if rid in BLOCK_IP_RULES and sev in ("high", "critical", "medium"):
            ips = [x for x in (a.get("src", "") + "," + (a.get("dest", "") if rid == "ESG-R11" else "")).split(",") if x]
            for ip in ips:
                ok, why = ip_ok_to_block(ip, allow)
                if ok and ("block_ip", ip) not in seen:
                    seen.add(("block_ip", ip))
                    actions.append({"action": "block_ip", "target": ip, "rule_id": rid, "alert_time": first})
                elif not ok:
                    skipped.append((rid, ip, why))
        if rid in DISABLE_USER_RULES and sev == "critical":
            users = [u for u in a.get("user", "").split(",") if u]
            # R08: the account that was created/added is also disabled (parsed from the description)
            desc = a.get("description", "")
            if rid == "ESG-R08" and "created account " in desc:
                users.append(desc.split("created account ")[1].split(";")[0].strip())
            for u in users:
                lu = u.lower()
                if lu in PROTECTED_USERS or lu in admins:
                    skipped.append((rid, u, "protected account - escalate to a human"))
                elif ("disable_user", lu) not in seen:
                    seen.add(("disable_user", lu))
                    actions.append({"action": "disable_user", "target": u, "rule_id": rid, "alert_time": first})
    return actions, skipped


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--alerts", default=os.path.join(ROOT, "output", "alerts_tuned.csv"))
    ap.add_argument("--platform", choices=["windows", "linux"],
                    default="windows" if platform.system() == "Windows" else "linux")
    ap.add_argument("--execute", action="store_true", help="really run the commands (default: dry run)")
    ap.add_argument("--yes", action="store_true", help="skip the confirmation prompt")
    ap.add_argument("--undo", action="store_true", help="roll back the actions recorded in the action log")
    args = ap.parse_args()

    os.makedirs(os.path.dirname(LOG), exist_ok=True)
    allow, admins = load_allowlist()

    if args.undo:
        if not os.path.exists(LOG):
            print("No action log at %s" % LOG)
            return
        with open(LOG, encoding="utf-8") as f:
            done = [json.loads(l) for l in f if l.strip()]
        for d in done:
            if d.get("status") == "executed":
                for c in d["undo"]:
                    print(("UNDO  " if args.execute else "WOULD UNDO  ") + " ".join(c))
                    if args.execute:
                        subprocess.run(c, check=False)
        return

    with open(args.alerts, encoding="utf-8-sig") as f:
        rows = list(csv.DictReader(f))
    actions, skipped = plan(rows, allow, admins, triaged_fp())

    mode = "EXECUTE" if args.execute else "DRY-RUN"
    print("ESG SOC automated response - %s - platform %s - %d alerts read" % (mode, args.platform, len(rows)))
    print("-" * 78)
    if args.execute and not args.yes:
        print("About to apply %d actions on THIS machine." % len(actions))
        if input("Type YES to continue: ").strip() != "YES":
            print("Aborted.")
            return

    with open(LOG, "a", encoding="utf-8") as log:
        for a in actions:
            do, undo = commands(a["action"], a["target"], args.platform)
            status = "dry_run"
            for c in do:
                print("%s %-13s %-15s [%s]  %s" % ("RUN " if args.execute else "PLAN", a["action"], a["target"], a["rule_id"], " ".join(c)))
                if args.execute:
                    r = subprocess.run(c, capture_output=True, text=True)
                    status = "executed" if r.returncode == 0 else "failed: %s" % (r.stderr.strip()[:200])
            rec = dict(a, time=datetime.now(IST).isoformat(timespec="seconds"), mode=mode.lower(), platform=args.platform,
                       status=status, commands=do, undo=undo, case="IR-2026-1118-01")
            log.write(json.dumps(rec) + "\n")
    print("-" * 78)
    for s in skipped:
        print("SKIP  [%s] %s - %s" % s)
    print("\n%d actions %s; log: %s" % (len(actions), "executed" if args.execute else "planned (nothing changed)", LOG))


if __name__ == "__main__":
    sys.exit(main())
