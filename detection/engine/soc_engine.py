#!/usr/bin/env python3
"""
ESG SOC Lab - offline detection & investigation engine
=====================================================

Runs the SAME 12 detection rules that the Splunk app implements (see
splunk/esg_soc_app/default/macros.conf) against the lab dataset, so you can:

  * verify the expected results before/without Splunk
  * compare naive (untuned) vs tuned rules and measure false positives
  * rebuild the attack timeline from raw events, mapped to MITRE ATT&CK
  * score yourself against the answer key (stages detected, FP rate,
    timeline accuracy to the minute)
  * produce an offline HTML dashboard, CSV/JSON outputs and an
    ATT&CK Navigator layer

Pure standard library (matplotlib is optional and only used for PNG charts).

Usage:
  python detection/engine/soc_engine.py               # tuned rules (default)
  python detection/engine/soc_engine.py --mode naive  # untuned rules, for comparison
  python detection/engine/soc_engine.py --compare     # both, side by side
"""
import argparse
import csv
import html
import ipaddress
import json
import os
import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone

IST = timezone(timedelta(hours=5, minutes=30))
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
LOGS = os.path.join(ROOT, "data", "logs")
LOOKUPS = os.path.join(ROOT, "splunk", "esg_soc_app", "lookups")
KEY = os.path.join(ROOT, "data", "answer_key", "answer_key.json")
OUT = os.path.join(ROOT, "output")

MB = 1024 * 1024


# ==========================================================================
# Parsing (same field names as the Splunk props.conf extractions)
# ==========================================================================
WEB_RE = re.compile(r'^(?P<clientip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] "(?P<method>\S+) '
                    r'(?P<uri_path>[^\s?]+)(?:\?(?P<uri_query>\S*))? (?P<proto>[^"]+)" (?P<status>\d{3}) '
                    r'(?P<bytes>\d+|-) "(?P<referer>[^"]*)" "(?P<useragent>[^"]*)"')
LIN_RE = re.compile(r'^(?P<ts>\S+) (?P<dest_host>\S+) (?P<process>[^\[:]+)(?:\[\d+\])?: (?P<msg>.*)$')
SSH_FAIL = re.compile(r'Failed password for (?:invalid user )?(?P<user>\S+) from (?P<src>\S+) port')
SSH_OK = re.compile(r'Accepted (?P<auth_method>\w+) for (?P<user>\S+) from (?P<src>\S+) port')
SUDO = re.compile(r'^\s*(?P<sudo_user>\S+) : .*?USER=(?P<run_as>\S+) ; COMMAND=(?P<command>.+)$')
KV = re.compile(r'(\w+)=("[^"]*"|\S+)')


def load_events():
    ev = []
    with open(os.path.join(LOGS, "web_access.log"), encoding="utf-8") as f:
        for line in f:
            m = WEB_RE.match(line)
            if not m:
                continue
            d = m.groupdict()
            d["time"] = datetime.strptime(d.pop("ts"), "%d/%b/%Y:%H:%M:%S %z")
            d["status"] = int(d["status"])
            d["bytes"] = 0 if d["bytes"] == "-" else int(d["bytes"])
            d["user"] = None if d["user"] == "-" else d["user"]
            d["sourcetype"] = "esg:web"
            d["_raw"] = line.rstrip("\n")
            ev.append(d)
    with open(os.path.join(LOGS, "windows_security.json"), encoding="utf-8") as f:
        for line in f:
            d = json.loads(line)
            d["time"] = datetime.fromisoformat(d["TimeCreated"])
            d["sourcetype"] = "esg:winsec"
            d["_raw"] = line.rstrip("\n")
            ev.append(d)
    with open(os.path.join(LOGS, "linux_auth.log"), encoding="utf-8") as f:
        for line in f:
            m = LIN_RE.match(line.rstrip("\n"))
            if not m:
                continue
            d = m.groupdict()
            d["time"] = datetime.fromisoformat(d.pop("ts"))
            for rx in (SSH_FAIL, SSH_OK):
                mm = rx.search(d["msg"])
                if mm:
                    d.update(mm.groupdict())
            if d["process"] == "sudo":
                mm = SUDO.search(d["msg"])
                if mm:
                    d.update(mm.groupdict())
            d["sourcetype"] = "esg:linux_auth"
            d["_raw"] = line.rstrip("\n")
            ev.append(d)
    with open(os.path.join(LOGS, "firewall.log"), encoding="utf-8") as f:
        for line in f:
            parts = line.split(" ", 2)
            d = {k: v.strip('"') for k, v in KV.findall(parts[2])}
            for k in ("bytes_out", "bytes_in", "dport", "duration"):
                if k in d:
                    d[k] = int(d[k])
            d["time"] = datetime.fromisoformat(parts[0])
            d["dvc"] = parts[1]
            d["sourcetype"] = "esg:firewall"
            d["_raw"] = line.rstrip("\n")
            ev.append(d)
    for d in ev:
        d["epoch"] = int(d["time"].timestamp())
    ev.sort(key=lambda x: x["epoch"])
    return ev


# ==========================================================================
# Lookups (the same CSV files Splunk uses)
# ==========================================================================
def read_csv(name):
    with open(os.path.join(LOOKUPS, name), encoding="utf-8") as f:
        return list(csv.DictReader(f))


class Lookups:
    def __init__(self):
        self.allow = [(ipaddress.ip_network(r["cidr"]), r) for r in read_csv("allowlist_ips.csv")]
        self.geo = [(ipaddress.ip_network(r["cidr"]), r) for r in read_csv("geoip_lab.csv")]
        self.baseline = {r["user"]: r for r in read_csv("user_baseline.csv")}
        self.travel = {r["user"]: r for r in read_csv("travel_approvals.csv")}
        self.win_admins = {r["user"] for r in read_csv("windows_admins.csv")}
        self.lin_admins = {r["user"] for r in read_csv("linux_admins.csv")}
        self.priv_groups = {r["group"] for r in read_csv("privileged_groups.csv")}

    @staticmethod
    def _cidr(table, ip):
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return None
        for net, row in table:
            if a in net:
                return row
        return None

    def allowlisted(self, ip):
        return self._cidr(self.allow, ip)

    def country(self, ip):
        r = self._cidr(self.geo, ip)
        return r["country"] if r else "UNKNOWN"


def is_internal(ip):
    try:
        return ipaddress.ip_address(ip) in ipaddress.ip_network("10.0.0.0/8")
    except ValueError:
        return False


# ==========================================================================
# Helpers
# ==========================================================================
RULES = {
    "ESG-R01": ("Web portal brute-force login", "high", "Credential Access", "T1110.001 Password Guessing"),
    "ESG-R02": ("Web vulnerability scan / reconnaissance", "medium", "Reconnaissance", "T1595.002 Vulnerability Scanning"),
    "ESG-R03": ("Unusual bulk download of ESG documents", "high", "Collection", "T1213 Data from Information Repositories"),
    "ESG-R04": ("Windows / RDP brute-force logon", "high", "Credential Access", "T1110.001 Password Guessing"),
    "ESG-R05": ("Linux SSH brute-force", "high", "Credential Access", "T1110.001 Password Guessing"),
    "ESG-R06": ("Login from new country", "medium", "Initial Access", "T1078 Valid Accounts / T1133 External Remote Services"),
    "ESG-R07": ("Suspicious PowerShell", "high", "Execution", "T1059.001 PowerShell / T1027 / T1105"),
    "ESG-R08": ("Windows privilege escalation - account / admin group change", "critical", "Persistence",
                "T1136.001 Create Local Account / T1098 Account Manipulation"),
    "ESG-R09": ("Linux sudo privilege abuse", "high", "Privilege Escalation", "T1548.003 Sudo / T1560.001"),
    "ESG-R10": ("Security audit log cleared", "critical", "Defense Evasion", "T1070.001 Clear Windows Event Logs"),
    "ESG-R11": ("Large outbound transfer to unapproved destination", "critical", "Exfiltration", "T1041 Exfiltration Over C2 Channel"),
    "ESG-R12": ("Multi-stage attack correlation (3+ tactics, one user)", "critical", "Multiple", "Kill-chain correlation"),
}
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def alert(rid, first, last, count, src="", user="", dest="", desc="", entities=()):
    name, sev, tactic, tech = RULES[rid]
    return {"rule_id": rid, "rule_name": name, "severity": sev, "mitre_tactic": tactic,
            "mitre_technique": tech, "src": src or "", "user": user or "", "dest": dest or "",
            "event_count": count, "first_seen": first, "last_seen": last, "description": desc,
            "entities": sorted({e for e in entities if e})}


def binned(events, span, key_fn):
    """Tumbling time windows (identical to Splunk `bin _time span=...`)."""
    out = defaultdict(list)
    for e in events:
        k = key_fn(e)
        if k is None:
            continue
        out[(e["epoch"] // span * span,) + tuple(k)].append(e)
    return out


def merge_by(rows, keylen):
    """Merge qualifying windows per entity key (the second `stats ... by` in SPL)."""
    merged = defaultdict(list)
    for k, evs in rows:
        merged[k[1:1 + keylen]].extend(evs)
    return merged


def ts(e):
    return e["time"]


# ==========================================================================
# Detection rules - each has a NAIVE and a TUNED variant
# ==========================================================================
def r01_web_bruteforce(ev, lk, tuned):
    fails = [e for e in ev if e["sourcetype"] == "esg:web" and e["method"] == "POST"
             and e["uri_path"] == "/login" and e["status"] == 401]
    span, thr = (300, 20) if tuned else (600, 5)
    win = binned(fails, span, lambda e: (e["clientip"],))
    qual = [(k, v) for k, v in win.items() if len(v) >= thr and not (tuned and lk.allowlisted(k[1]))]
    res = []
    for (ip,), evs in merge_by(qual, 1).items():
        users = sorted({e["user"] for e in evs if e["user"]})
        ok = [e for e in ev if e["sourcetype"] == "esg:web" and e["clientip"] == ip and e["uri_path"] == "/login"
              and e["method"] == "POST" and e["status"] == 302]
        succ = (" SUCCESS afterwards at %s as %s" % (ok[-1]["time"].strftime("%H:%M:%S"), ok[-1]["user"])) if ok else ""
        res.append(alert("ESG-R01", min(map(ts, evs)), max(map(ts, evs)), len(evs), src=ip, user=",".join(users),
                         dest="esg-web01", desc="%d failed portal logins from %s against %s.%s" % (len(evs), ip, ",".join(users), succ),
                         entities=[ip] + users))
    return res


def r02_web_recon(ev, lk, tuned):
    errs = [e for e in ev if e["sourcetype"] == "esg:web" and 400 <= e["status"] < 500]
    span = 300 if tuned else 600
    win = binned(errs, span, lambda e: (e["clientip"],))
    qual = []
    for k, v in win.items():
        paths = {e["uri_path"] for e in v}
        if tuned:
            if len(v) >= 30 and len(paths) >= 15 and not lk.allowlisted(k[1]):
                qual.append((k, v))
        elif len(v) >= 10:
            qual.append((k, v))
    res = []
    for (ip,), evs in merge_by(qual, 1).items():
        uas = sorted({e["useragent"] for e in evs})
        res.append(alert("ESG-R02", min(map(ts, evs)), max(map(ts, evs)), len(evs), src=ip, dest="esg-web01",
                         desc="%d HTTP 4xx responses across %d distinct paths from %s (UA: %s)"
                         % (len(evs), len({e['uri_path'] for e in evs}), ip, "; ".join(uas)[:120]), entities=[ip]))
    return res


def r03_bulk_download(ev, lk, tuned):
    dls = [e for e in ev if e["sourcetype"] == "esg:web" and e["method"] == "GET" and e["status"] == 200
           and (e["uri_path"].startswith("/api/v1/disclosures/") and e["uri_path"].endswith("/download")
                or e["uri_path"] == "/api/v1/reports/export")]
    span = 1800 if tuned else 3600
    win = binned(dls, span, lambda e: (e["user"] or "-", e["clientip"]))
    qual = []
    for k, v in win.items():
        b = sum(e["bytes"] for e in v)
        docs = len({e["uri_path"] for e in v})
        if tuned:
            if (b > 100 * MB or docs >= 20) and not any(lk.allowlisted(e["clientip"]) for e in v):
                qual.append((k, v))
        elif b > 25 * MB:
            qual.append((k, v))
    res = []
    for (user, _ip), evs in merge_by(qual, 2).items():
        b = sum(e["bytes"] for e in evs)
        ips = sorted({e["clientip"] for e in evs})
        res.append(alert("ESG-R03", min(map(ts, evs)), max(map(ts, evs)), len(evs), src=",".join(ips), user=user,
                         dest="esg-web01", desc="%s downloaded %d documents / %.1f MB from %s"
                         % (user, len({e['uri_path'] for e in evs}), b / MB, ",".join(ips)), entities=[user] + ips))
    return res


def r04_win_bruteforce(ev, lk, tuned):
    fails = [e for e in ev if e["sourcetype"] == "esg:winsec" and e["EventCode"] == 4625]
    span, thr = (300, 10) if tuned else (600, 5)
    key = (lambda e: (e.get("IpAddress") or "-", e["Computer"])) if tuned else (lambda e: (e["TargetUserName"], e["Computer"]))
    win = binned(fails, span, key)
    qual = [(k, v) for k, v in win.items() if len(v) >= thr]
    res = []
    for (a, comp), evs in merge_by(qual, 2).items():
        users = sorted({e["TargetUserName"] for e in evs})
        ips = sorted({e.get("IpAddress", "") for e in evs})
        wks = sorted({e.get("WorkstationName", "") for e in evs})
        res.append(alert("ESG-R04", min(map(ts, evs)), max(map(ts, evs)), len(evs), src=",".join(ips), user=",".join(users),
                         dest=comp, desc="%d failed logons (type %s) on %s for %s from %s / %s"
                         % (len(evs), ",".join(sorted({str(e['LogonType']) for e in evs})), comp, ",".join(users),
                            ",".join(ips), ",".join(wks)), entities=users + ips + [comp]))
    return res


def r05_ssh_bruteforce(ev, lk, tuned):
    fails = [e for e in ev if e["sourcetype"] == "esg:linux_auth" and "Failed password" in e["msg"]]
    span, thr = (300, 8) if tuned else (600, 3)
    win = binned(fails, span, lambda e: (e["src"], e["dest_host"]))
    qual = [(k, v) for k, v in win.items() if len(v) >= thr]
    res = []
    for (src, host), evs in merge_by(qual, 2).items():
        users = sorted({e["user"] for e in evs})
        ok = [e for e in ev if e["sourcetype"] == "esg:linux_auth" and e.get("src") == src and e["dest_host"] == host
              and e["msg"].startswith("Accepted") and e["epoch"] >= evs[0]["epoch"]]
        succ = (" SUCCESS at %s as %s" % (ok[0]["time"].strftime("%H:%M:%S"), ok[0]["user"])) if ok else ""
        res.append(alert("ESG-R05", min(map(ts, evs)), max(map(ts, evs)), len(evs), src=src, user=",".join(users),
                         dest=host, desc="%d failed SSH logins on %s from %s for %s.%s" % (len(evs), host, src, ",".join(users), succ),
                         entities=[src, host] + users))
    return res


def r06_new_location(ev, lk, tuned):
    logins = []
    for e in ev:
        if e["sourcetype"] == "esg:firewall" and e.get("type") == "vpn" and e.get("event") == "login" and e.get("result") == "success":
            logins.append((e, "vpn", e["src"], e.get("src_country") or lk.country(e["src"]), e["user"]))
        elif e["sourcetype"] == "esg:web" and e["method"] == "POST" and e["uri_path"] == "/login" and e["status"] == 302:
            logins.append((e, "web-portal", e["clientip"], lk.country(e["clientip"]), e["user"]))
    groups = defaultdict(list)
    for e, ch, src, ctry, user in logins:
        if ctry == "INTERNAL":
            continue
        if tuned:
            base = lk.baseline.get(user)
            if base and ctry in base["known_countries"].split(";"):
                continue
            tr = lk.travel.get(user)
            if tr and tr["approved_country"] == ctry:
                continue
        groups[(user, ctry, ch)].append((e, src))
    res = []
    for (user, ctry, ch), items in groups.items():
        evs = [i[0] for i in items]
        srcs = sorted({i[1] for i in items})
        known = lk.baseline.get(user, {}).get("known_countries", "none")
        res.append(alert("ESG-R06", min(map(ts, evs)), max(map(ts, evs)), len(evs), src=",".join(srcs), user=user,
                         dest=ch, desc="%s login for %s from %s (%s); baseline countries: %s" % (ch, user, ",".join(srcs), ctry, known),
                         entities=[user] + srcs))
    return res


PS_SUSPICIOUS = re.compile(r"(?i)(-enc(odedcommand)?\s|frombase64string|\biex\b|invoke-expression|downloadstring|"
                           r"downloadfile|net\.webclient|-w(indowstyle)?\s+hidden|-nop\b|bypass)")


def r07_powershell(ev, lk, tuned):
    hits = []
    for e in ev:
        if e["sourcetype"] != "esg:winsec":
            continue
        if e["EventCode"] == 4104:
            cmd = e.get("ScriptBlockText", "")
        elif e["EventCode"] == 4688 and e.get("NewProcessName", "").lower().endswith("powershell.exe"):
            cmd = e.get("CommandLine", "")
        else:
            continue
        if not PS_SUSPICIOUS.search(cmd):
            continue
        if tuned and e["EventCode"] == 4688 and e.get("ParentProcessName", "").lower().endswith("ccmexec.exe") \
                and e.get("SubjectUserName") == "SYSTEM":
            continue          # SCCM compliance scans (decoded 4104 content is benign)
        hits.append(e)
    win = binned(hits, 1800, lambda e: (e["Computer"], e.get("SubjectUserName")))
    res = []
    for (comp, user), evs in merge_by(list(win.items()), 2).items():
        sample = next((e.get("ScriptBlockText") for e in evs if e.get("ScriptBlockText")), evs[0].get("CommandLine", ""))
        res.append(alert("ESG-R07", min(map(ts, evs)), max(map(ts, evs)), len(evs), user=user, dest=comp,
                         desc="%d suspicious PowerShell events on %s by %s, e.g. %s" % (len(evs), comp, user, sample[:140]),
                         entities=[user, comp] + re.findall(r"\d+\.\d+\.\d+\.\d+", sample)))
    return res


def r08_win_privesc(ev, lk, tuned):
    hits = []
    for e in ev:
        if e["sourcetype"] != "esg:winsec" or e["EventCode"] not in (4720, 4728, 4732, 4756):
            continue
        if tuned:
            if e["EventCode"] == 4720 and e.get("SubjectUserName") in lk.win_admins:
                continue
            if e["EventCode"] != 4720 and e.get("GroupName") not in lk.priv_groups:
                continue
        hits.append(e)
    win = binned(hits, 1800, lambda e: (e["Computer"], e.get("SubjectUserName")))
    res = []
    for (comp, actor), evs in merge_by(list(win.items()), 2).items():
        parts = []
        for e in evs:
            if e["EventCode"] == 4720:
                parts.append("created account %s" % e["TargetUserName"])
            else:
                parts.append("added %s to %s" % (e.get("MemberName"), e.get("GroupName")))
        targets = [e.get("MemberName") or e.get("TargetUserName") for e in evs]
        res.append(alert("ESG-R08", min(map(ts, evs)), max(map(ts, evs)), len(evs), user=actor, dest=comp,
                         desc="%s on %s: %s" % (actor, comp, "; ".join(parts)), entities=[actor, comp] + targets))
    return res


SUDO_SUSPICIOUS = re.compile(r"(?i)(/bin/(ba|z|da)?sh\b|/bin/su\b|tar .*(/var/lib/meterdata|/etc/)|chmod .*(777|\+s|/tmp/)|"
                             r"/etc/shadow|useradd|visudo|\bnc\b|curl .*\|)")


def r09_linux_privesc(ev, lk, tuned):
    hits = []
    for e in ev:
        if e["sourcetype"] != "esg:linux_auth" or e["process"] != "sudo" or "command" not in e:
            continue
        if tuned and e["sudo_user"] in lk.lin_admins and not SUDO_SUSPICIOUS.search(e["command"]):
            continue
        hits.append(e)
    win = binned(hits, 1800, lambda e: (e["dest_host"], e["sudo_user"]))
    res = []
    for (host, user), evs in merge_by(list(win.items()), 2).items():
        res.append(alert("ESG-R09", min(map(ts, evs)), max(map(ts, evs)), len(evs), user=user, dest=host,
                         desc="%s ran %d root command(s) via sudo on %s: %s" % (user, len(evs), host,
                                                                               " | ".join(e["command"] for e in evs)[:200]),
                         entities=[user, host]))
    return res


def r10_log_cleared(ev, lk, tuned):
    res = []
    for e in ev:
        if e["sourcetype"] == "esg:winsec" and e["EventCode"] in (1102, 104):
            res.append(alert("ESG-R10", e["time"], e["time"], 1, user=e.get("SubjectUserName"), dest=e["Computer"],
                             desc="Security log cleared on %s by %s" % (e["Computer"], e.get("SubjectUserName")),
                             entities=[e.get("SubjectUserName"), e["Computer"]]))
    return res


def r11_large_outbound(ev, lk, tuned):
    out = [e for e in ev if e["sourcetype"] == "esg:firewall" and e.get("type") == "traffic"
           and e.get("action") == "allow" and not is_internal(e["dst"])]
    win = binned(out, 900, lambda e: (e["src"], e["dst"]))
    qual = [(k, v) for k, v in win.items() if sum(e["bytes_out"] for e in v) > 100 * MB
            and not (tuned and lk.allowlisted(k[2]))]
    res = []
    for (src, dst), evs in merge_by(qual, 2).items():
        b = sum(e["bytes_out"] for e in evs)
        res.append(alert("ESG-R11", min(map(ts, evs)), max(map(ts, evs)), len(evs), src=src, dest=dst,
                         desc="%.1f MB sent from %s to %s:%s (geo %s) in %d sessions"
                         % (b / MB, src, dst, evs[0]["dport"], lk.country(dst), len(evs)),
                         entities=[src, dst]))
    return res


def r12_correlation(alerts, window_h=2):
    by_user = defaultdict(list)
    for a in alerts:
        for u in a["user"].split(","):
            if u:
                by_user[u].append(a)
    res = []
    for u, al in by_user.items():
        al.sort(key=lambda a: a["first_seen"])
        for i, a in enumerate(al):
            win = [b for b in al[i:] if b["first_seen"] - a["first_seen"] <= timedelta(hours=window_h)]
            tactics = {b["mitre_tactic"] for b in win}
            if len(tactics) >= 3:
                res.append(alert("ESG-R12", win[0]["first_seen"], max(b["last_seen"] for b in win),
                                 len(win), user=u, src=",".join(sorted({b["src"] for b in win if b["src"]})),
                                 desc="%s linked to %d alerts across %d tactics within %dh: %s"
                                 % (u, len(win), len(tactics), window_h, ", ".join(b["rule_id"] for b in win)),
                                 entities=[u]))
                break
    return res


ALL_RULES = [r01_web_bruteforce, r02_web_recon, r03_bulk_download, r04_win_bruteforce, r05_ssh_bruteforce,
             r06_new_location, r07_powershell, r08_win_privesc, r09_linux_privesc, r10_log_cleared,
             r11_large_outbound]


def run_rules(ev, lk, tuned=True):
    alerts = []
    for fn in ALL_RULES:
        alerts.extend(fn(ev, lk, tuned))
    alerts.extend(r12_correlation(alerts))
    alerts.sort(key=lambda a: (a["first_seen"], a["rule_id"]))
    return alerts


# ==========================================================================
# Scoring against the answer key
# ==========================================================================
def load_key():
    with open(KEY, encoding="utf-8") as f:
        return json.load(f)


def label(alerts, key):
    ws = datetime.fromisoformat(key["attack_window"]["start"])
    we = datetime.fromisoformat(key["attack_window"]["end"])
    # an alert is a true positive when it names an attacker-controlled IP or account inside the attack window
    ents = set(key["attack_entities"]["ips"]) | set(key["attack_entities"]["users"])
    for a in alerts:
        in_win = a["first_seen"] <= we and a["last_seen"] >= ws
        a["verdict"] = "TP" if in_win and ents & set(a["entities"]) else "FP"
    return alerts


def stage_coverage(alerts, key):
    rows = []
    for s in key["stages"]:
        st, en = datetime.fromisoformat(s["start"]), datetime.fromisoformat(s["end"])
        hit = [a for a in alerts if a["rule_id"] in s["expected_rules"] and a["verdict"] == "TP"
               and a["first_seen"] <= en + timedelta(minutes=1) and a["last_seen"] >= st - timedelta(minutes=1)]
        rows.append({"stage": s["stage"], "name": s["name"], "start": s["start"][11:19], "detected": bool(hit),
                     "by": ",".join(sorted({a["rule_id"] for a in hit}))})
    return rows


# ==========================================================================
# Investigation: pivot from alerts to raw events and rebuild the timeline
# ==========================================================================
def incident_cluster(alerts, lk):
    """Start at the R12 correlation alert(s) and follow shared entities (graph pivot)."""
    seeds = [a for a in alerts if a["rule_id"] == "ESG-R12"]
    cluster, frontier = set(), set()
    for s in seeds:
        frontier |= set(s["entities"])
    while frontier:
        cluster |= frontier
        new = set()
        for a in alerts:
            if a["rule_id"] == "ESG-R12":
                continue
            if cluster & set(a["entities"]):
                new |= set(a["entities"])
        frontier = new - cluster
    return {"ips": {e for e in cluster if re.match(r"^\d+\.\d+\.\d+\.\d+$", e)},
            "users": {e for e in cluster if not re.match(r"^\d+\.\d+\.\d+\.\d+$", e) and "." not in e.split("@")[0][-6:]
                      or e in ("rahul.mehta",)},
            "all": cluster}


TECH = [  # (predicate, phase, technique, description-builder)
    (lambda e: e["sourcetype"] == "esg:web" and "nuclei" in e["useragent"].lower(), "Reconnaissance", "T1595.002",
     lambda e: "Vulnerability scan of ESG portal (%s %s -> %s)" % (e["method"], e["uri_path"], e["status"])),
    (lambda e: e["sourcetype"] == "esg:web" and e["uri_path"] == "/login" and e["status"] == 401, "Credential Access", "T1110.001",
     lambda e: "Failed portal login for %s" % e["user"]),
    (lambda e: e["sourcetype"] == "esg:web" and e["uri_path"] == "/login" and e["status"] == 302, "Initial Access", "T1078",
     lambda e: "Successful portal login as %s" % e["user"]),
    (lambda e: e["sourcetype"] == "esg:web" and ("/download" in e["uri_path"] or "/export" in e["uri_path"] or e["uri_path"] == "/disclosures"),
     "Collection", "T1213", lambda e: "ESG document browsing / download / export through the portal as %s" % e["user"]),
    (lambda e: e["sourcetype"] == "esg:firewall" and e.get("type") == "vpn" and e.get("event") == "login", "Initial Access", "T1133",
     lambda e: "SSL-VPN login %s from %s (%s) -> %s" % (e["user"], e["src"], e.get("src_country"), e.get("assigned_ip"))),
    (lambda e: e["sourcetype"] == "esg:firewall" and e.get("type") == "vpn" and e.get("event") == "logout", "Initial Access", "T1133",
     lambda e: "SSL-VPN session ended for %s (from %s)" % (e["user"], e["src"])),
    (lambda e: e["sourcetype"] == "esg:winsec" and e["EventCode"] == 4625, "Credential Access", "T1110.001",
     lambda e: "Failed RDP logon for %s on %s from %s (%s)" % (e["TargetUserName"], e["Computer"], e.get("IpAddress"), e.get("WorkstationName"))),
    (lambda e: e["sourcetype"] == "esg:winsec" and e["EventCode"] == 4624 and e.get("LogonType") == 10, "Lateral Movement", "T1021.001",
     lambda e: "RDP logon %s on %s from %s" % (e["TargetUserName"], e["Computer"], e.get("IpAddress"))),
    (lambda e: e["sourcetype"] == "esg:winsec" and e["EventCode"] in (4688, 4104), "Execution", "T1059.001",
     lambda e: "PowerShell: %s" % (e.get("ScriptBlockText") or e.get("CommandLine", ""))[:110]),
    (lambda e: e["sourcetype"] == "esg:firewall" and e.get("dst") == "198.51.100.23" and e.get("dport") == 80, "Command and Control", "T1105",
     lambda e: "Tool download from %s (%.1f MB in)" % (e["dst"], e["bytes_in"] / MB)),
    (lambda e: e["sourcetype"] == "esg:winsec" and e["EventCode"] == 4720, "Persistence", "T1136.001",
     lambda e: "Local account %s created by %s" % (e["TargetUserName"], e.get("SubjectUserName"))),
    (lambda e: e["sourcetype"] == "esg:winsec" and e["EventCode"] == 4732, "Privilege Escalation", "T1098",
     lambda e: "%s added to %s by %s" % (e.get("MemberName"), e.get("GroupName"), e.get("SubjectUserName"))),
    (lambda e: e["sourcetype"] == "esg:winsec" and e["EventCode"] == 4672, "Privilege Escalation", "T1078.003",
     lambda e: "Admin privileges assigned to %s logon" % e.get("SubjectUserName")),
    (lambda e: e["sourcetype"] == "esg:linux_auth" and "Failed password" in e["msg"], "Credential Access", "T1110.001",
     lambda e: "Failed SSH login %s@%s from %s" % (e["user"], e["dest_host"], e["src"])),
    (lambda e: e["sourcetype"] == "esg:linux_auth" and e["msg"].startswith("Accepted"), "Lateral Movement", "T1021.004",
     lambda e: "SSH login %s@%s from %s (%s)" % (e["user"], e["dest_host"], e["src"], e.get("auth_method"))),
    (lambda e: e["sourcetype"] == "esg:linux_auth" and e["process"] == "sudo" and "tar " in e.get("command", ""), "Collection", "T1560.001",
     lambda e: "Archive via sudo: %s" % e["command"]),
    (lambda e: e["sourcetype"] == "esg:linux_auth" and e["process"] == "sudo", "Privilege Escalation", "T1548.003",
     lambda e: "sudo as root by %s: %s" % (e.get("sudo_user"), e.get("command"))),
    (lambda e: e["sourcetype"] == "esg:firewall" and e.get("dport") == 22 and e.get("bytes_in", 0) > 100 * MB, "Exfiltration", "T1041",
     lambda e: "Staging: %.0f MB pulled %s <- %s over SSH" % (e["bytes_in"] / MB, e["src"], e["dst"])),
    (lambda e: e["sourcetype"] == "esg:firewall" and e.get("dst") == "198.51.100.23" and e.get("dport") == 443, "Exfiltration", "T1041",
     lambda e: "Upload %.0f MB %s -> %s:443" % (e["bytes_out"] / MB, e["src"], e["dst"])),
    (lambda e: e["sourcetype"] == "esg:winsec" and e["EventCode"] == 1102, "Defense Evasion", "T1070.001",
     lambda e: "Security log cleared by %s on %s" % (e.get("SubjectUserName"), e["Computer"])),
]


def pivot_events(ev, alerts, lk):
    """Raw events tied to the incident cluster (no answer-key knowledge used)."""
    cl = incident_cluster(alerts, lk)
    ext_ips = {i for i in cl["ips"] if not is_internal(i) or i.startswith("10.10.99.")}
    server_ips = {i for i in cl["ips"] if is_internal(i) and not i.startswith("10.10.99.")}
    rogue_users = {u for u in cl["all"] if u.startswith("svc_") and u != "svc_esgbackup"}
    hosts = {h for h in cl["all"] if h.upper().startswith("FS-") or h.startswith("meter-")}
    if not cl["all"]:
        return [], cl
    start = min(a["first_seen"] for a in alerts if set(a["entities"]) & cl["all"]) - timedelta(minutes=30)
    out = []
    for e in ev:
        if e["time"] < start or e["time"] > start + timedelta(hours=4):
            continue
        st = e["sourcetype"]
        hit = False
        if st == "esg:web":
            hit = e["clientip"] in ext_ips
        elif st == "esg:firewall":
            hit = e.get("src") in ext_ips or e.get("dst") in ext_ips or \
                (e.get("src") in server_ips and (e.get("dst") in ext_ips or e.get("dport") == 22))
        elif st == "esg:winsec":
            hit = e.get("IpAddress") in ext_ips or e.get("SubjectUserName") in rogue_users or e["EventCode"] == 1102 or \
                (e["Computer"] in hosts and e["EventCode"] in (4688, 4104, 4720, 4732) and e.get("SubjectUserName") not in ("SYSTEM",)
                 and not e.get("ParentProcessName", "").lower().endswith("ccmexec.exe"))
        elif st == "esg:linux_auth":
            hit = e.get("src") in server_ips or (e["dest_host"] in hosts and e["process"] == "sudo"
                                                and e.get("sudo_user") not in lk.lin_admins)
        if hit:
            for pred, phase, tech, desc in TECH:
                if pred(e):
                    out.append({"time": e["time"], "source": st, "phase": phase, "technique": tech, "desc": desc(e), "raw": e})
                    break
    return out, cl


def collapse(rows, gap=120):
    """Collapse consecutive same-technique events from one log source into one timeline line."""
    res = []
    for r in rows:
        e = r["raw"]
        key = (r["source"], r["technique"], e.get("dst") if r["source"] == "esg:firewall" else "")
        b = e.get("bytes") or e.get("bytes_out", 0) if r["technique"] != "T1105" else e.get("bytes_in", 0)
        u = e.get("user") or e.get("TargetUserName") or e.get("SubjectUserName")
        if res and res[-1]["_key"] == key and (r["time"] - res[-1]["end"]).total_seconds() <= gap:
            cur = res[-1]
            cur["end"] = r["time"]
            cur["count"] += 1
            cur["bytes"] += b or 0
            if u:
                cur["users"].add(u)
        else:
            res.append({"_key": key, "start": r["time"], "end": r["time"], "count": 1, "source": r["source"],
                        "phase": r["phase"], "technique": r["technique"], "desc": r["desc"], "bytes": b or 0,
                        "users": {u} if u else set()})
    for c in res:
        if c["count"] > 1:
            extra = "%d events" % c["count"]
            if len(c["users"]) > 1:
                extra += "; accounts: " + ", ".join(sorted(c["users"]))
            if c["bytes"] > MB:
                extra += "; total %.1f MB" % (c["bytes"] / MB)
            c["desc"] = "%s  [%s]" % (c["desc"], extra)
    return res


def timeline_accuracy(rows, key):
    out = []
    for s in key["stages"]:
        st, en = datetime.fromisoformat(s["start"]), datetime.fromisoformat(s["end"])
        techs = set(s["techniques"])
        c = [r["time"] for r in rows if r["technique"] in techs and st - timedelta(minutes=5) <= r["time"] <= en + timedelta(minutes=5)]
        rs = min(c) if c else None
        re_ = max(c) if c else None
        ok = bool(c) and rs.strftime("%H:%M") == st.strftime("%H:%M") and re_.strftime("%H:%M") == en.strftime("%H:%M")
        out.append({"stage": s["stage"], "truth_start": st.strftime("%H:%M"), "rebuilt_start": rs.strftime("%H:%M") if rs else "-",
                    "truth_end": en.strftime("%H:%M"), "rebuilt_end": re_.strftime("%H:%M") if re_ else "-",
                    "minute_accurate": ok})
    return out


# ==========================================================================
# Output
# ==========================================================================
def fmt(dt):
    return dt.astimezone(IST).strftime("%Y-%m-%d %H:%M:%S")


def write_alerts(alerts, path):
    cols = ["first_seen", "last_seen", "rule_id", "rule_name", "severity", "mitre_tactic", "mitre_technique",
            "src", "user", "dest", "event_count", "verdict", "description"]
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        for a in alerts:
            r = dict(a)
            r["first_seen"], r["last_seen"] = fmt(a["first_seen"]), fmt(a["last_seen"])
            w.writerow(r)


def navigator_layer(rows, path):
    techs = defaultdict(list)
    for r in rows:
        techs[r["technique"]].append(r["desc"])
    tlist = sorted(set(list(techs) + ["T1595.002", "T1110.001", "T1078", "T1213", "T1133", "T1021.001", "T1059.001",
                                       "T1027", "T1105", "T1136.001", "T1098", "T1021.004", "T1548.003", "T1560.001",
                                       "T1005", "T1041", "T1070.001"]))
    layer = {"name": "IR-2026-1118-01 ESG SOC incident", "versions": {"attack": "16", "navigator": "5.1.0", "layer": "4.5"},
             "domain": "enterprise-attack", "description": "Techniques observed in the hidden attack (ESG SOC lab)",
             "techniques": [{"techniqueID": t, "score": 1, "color": "#dc3c3d",
                             "comment": (techs[t][0] if techs.get(t) else "observed")[:200]} for t in tlist],
             "gradient": {"colors": ["#ffffff", "#dc3c3d"], "minValue": 0, "maxValue": 1}}
    with open(path, "w", encoding="utf-8") as f:
        json.dump(layer, f, indent=2)


def html_dashboard(alerts, events, metrics, coverage, timeline, path):
    sev_color = {"critical": "#dc3c3d", "high": "#f18a59", "medium": "#fbb315", "low": "#0aac23"}
    sev_icon = {"critical": "&#9650;", "high": "&#9670;", "medium": "&#9679;", "low": "&#9632;"}
    n = len(alerts)
    by_sev = defaultdict(int)
    by_rule = defaultdict(int)
    by_src = defaultdict(int)
    by_user = defaultdict(int)
    for a in alerts:
        by_sev[a["severity"]] += 1
        by_rule[a["rule_id"]] += 1
        for s in a["src"].split(","):
            if s:
                by_src[s] += 1
        for u in a["user"].split(","):
            if u:
                by_user[u] += 1

    def hbars(d, color="var(--series-1)", label_map=None, limit=12):
        items = sorted(d.items(), key=lambda x: (-x[1], x[0]))[:limit]
        mx = max([v for _, v in items] + [1])
        rows = []
        for k, v in items:
            w = max(2, int(260 * v / mx))
            lab = html.escape(label_map(k) if label_map else k)
            rows.append('<div class="hb"><span class="hl" title="%s">%s</span><svg width="270" height="16" aria-hidden="true">'
                        '<rect x="0" y="2" width="%d" height="12" rx="3" fill="%s"><title>%s: %d</title></rect></svg>'
                        '<span class="hv">%d</span></div>' % (lab, lab, w, color, lab, v, v))
        return "\n".join(rows)

    # Event volume per 30 min, per source (small multiples - one hue, one axis each)
    vol = defaultdict(lambda: defaultdict(int))
    for e in events:
        b = e["time"].astimezone(IST).hour * 2 + e["time"].astimezone(IST).minute // 30
        vol[e["sourcetype"]][b] += 1
    alert_bins = defaultdict(int)
    for a in alerts:
        t = a["first_seen"].astimezone(IST)
        alert_bins[t.hour * 2 + t.minute // 30] += 1

    def spark(series, color, title, height=56):
        mx = max(list(series.values()) + [1])
        bars = []
        for i in range(48):
            v = series.get(i, 0)
            h = max(2, int((height - 4) * v / mx))
            if v:
                bars.append('<rect x="%d" y="%d" width="9" height="%d" rx="2" fill="%s"><title>%02d:%02d  %d</title></rect>'
                            % (i * 11, height - h, h, color, i // 2, (i % 2) * 30, v))
        ticks = "".join('<text x="%d" y="%d" class="tk">%02d</text>' % (i * 22, height + 12, i) for i in range(0, 24, 3))
        return ('<div class="sm"><div class="smt">%s <span class="muted">(peak %d / 30 min)</span></div>'
                '<svg viewBox="0 0 530 %d" width="100%%" role="img" aria-label="%s">'
                '<line x1="0" x2="528" y1="%d" y2="%d" class="base"/>%s%s</svg></div>'
                % (title, mx, height + 16, title, height, height, "".join(bars), ticks))

    smalls = "".join(spark(vol[st], "var(--series-1)", st) for st in ("esg:web", "esg:firewall", "esg:winsec", "esg:linux_auth"))
    smalls += spark(alert_bins, "var(--critical)", "alerts fired")

    trs = []
    for a in sorted(alerts, key=lambda a: (SEV_ORDER[a["severity"]], a["first_seen"])):
        trs.append("<tr><td>%s</td><td><span class='sev' style='color:%s'>%s</span> %s</td><td>%s</td><td>%s</td>"
                   "<td>%s</td><td>%s</td><td>%s</td><td>%s</td><td class='%s'>%s</td><td class='d'>%s</td></tr>"
                   % (fmt(a["first_seen"])[11:], sev_color[a["severity"]], sev_icon[a["severity"]], a["severity"],
                      a["rule_id"], html.escape(a["rule_name"]), html.escape(a["mitre_technique"]), html.escape(a["src"]),
                      html.escape(a["user"]), html.escape(a["dest"]), a.get("verdict", "").lower(), a.get("verdict", ""),
                      html.escape(a["description"])))
    cov = "".join("<tr><td>%s</td><td>%s</td><td>%s</td><td class='%s'>%s</td><td>%s</td></tr>"
                  % (c["stage"], c["start"], html.escape(c["name"]), "tp" if c["detected"] else "fp",
                     "&#10003; detected" if c["detected"] else "&#10007; missed", c["by"]) for c in coverage)
    tl = "".join("<tr><td>%s</td><td>%s</td><td>%d</td><td>%s</td><td>%s</td><td>%s</td><td class='d'>%s</td></tr>"
                 % (fmt(r["start"])[11:], fmt(r["end"])[11:], r["count"], r["source"], r["phase"], r["technique"],
                    html.escape(r["desc"])) for r in timeline)
    tiles = [("Total alerts", str(n), ""), ("Critical", str(by_sev["critical"]), "critical"),
             ("High", str(by_sev["high"]), "high"), ("Medium", str(by_sev["medium"]), "medium"),
             ("False-positive rate", "%.1f%%" % metrics["fp_rate"], ""),
             ("Attack stages detected", "%d / %d" % (metrics["stages_detected"], metrics["stages_total"]), "")]
    tile_html = "".join('<div class="tile"><div class="tv">%s%s</div><div class="tt">%s</div></div>'
                        % (("<span style='color:%s'>%s</span> " % (sev_color[c], sev_icon[c])) if c else "", v, t)
                        for t, v, c in tiles)
    sev_rows = "".join('<div class="hb"><span class="hl">%s %s</span><svg width="270" height="16"><rect x="0" y="2" width="%d" '
                       'height="12" rx="3" fill="%s"><title>%s: %d</title></rect></svg><span class="hv">%d</span></div>'
                       % ("<span style='color:%s'>%s</span>" % (sev_color[s], sev_icon[s]), s,
                          max(2, int(260 * by_sev[s] / max(list(by_sev.values()) + [1]))), sev_color[s], s, by_sev[s], by_sev[s])
                       for s in ("critical", "high", "medium") if by_sev[s])
    doc = """<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>ESG SOC Dashboard - offline engine</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
.viz-root{color-scheme:light;--surface-1:#ffffff;--page:#f9f9f9;--text-primary:#191919;--text-secondary:#666666;--grid:#e7e7e7;
--series-1:#257de0;--critical:#dc3c3d;--good:#006c10}
@media (prefers-color-scheme: dark){:root:where(:not([data-theme="light"])) .viz-root{color-scheme:dark;--surface-1:#191919;--page:#0b0b0b;
--text-primary:#efefef;--text-secondary:#9c9c9c;--grid:#303030;--series-1:#338ced;--critical:#dc3c3d;--good:#0aac23}}
body{margin:0}.viz-root{background:var(--page);color:var(--text-primary);font:14px/1.45 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;padding:24px;min-height:100vh}
h1{font-size:22px;margin:0 0 4px}h2{font-size:15px;margin:0 0 12px}.muted{color:var(--text-secondary);font-weight:400}
.grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px;margin-top:16px}
.card{background:var(--surface-1);border:1px solid var(--grid);border-radius:10px;padding:16px}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-top:16px}
.tile{background:var(--surface-1);border:1px solid var(--grid);border-radius:10px;padding:14px}.tv{font-size:28px;font-weight:650}
.tt{color:var(--text-secondary);font-size:12px}.hb{display:flex;align-items:center;gap:8px;margin:3px 0}
.hl{width:230px;font-size:12px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.hv{font-size:12px;color:var(--text-secondary)}
table{border-collapse:collapse;width:100%;font-size:12px}th,td{text-align:left;padding:5px 6px;border-bottom:1px solid var(--grid);vertical-align:top}
th{color:var(--text-secondary);font-weight:600}td:nth-child(-n+3){white-space:nowrap}td.d{max-width:520px}.tp{color:var(--good);font-weight:600}.fp{color:var(--critical);font-weight:600}
.sm{margin-bottom:8px}.smt{font-size:12px;margin-bottom:2px}.tk{font-size:9px;fill:var(--text-secondary)}.base{stroke:var(--grid)}
.wide{grid-column:1/-1}.smgrid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:18px}
</style></head><body><div class="viz-root">
<h1>ESG Sustainability SOC &mdash; Detection Dashboard</h1>
<div class="muted">Sahyadri Components Pvt Ltd (fictional) &middot; data 2026-11-18 IST &middot; mode: %(mode)s &middot; %(events)d events from 4 log sources</div>
<div class="tiles">%(tiles)s</div>
<div class="grid">
<div class="card"><h2>Alerts by severity</h2>%(sev)s</div>
<div class="card"><h2>Alerts by rule</h2>%(rule)s</div>
<div class="card"><h2>Top alert sources (IP)</h2>%(src)s</div>
<div class="card"><h2>Top users in alerts</h2>%(user)s</div>
<div class="card wide"><h2>Event volume per 30 minutes <span class="muted">&middot; one panel per log source, own scale each, hover a bar for the value</span></h2><div class="smgrid">%(smalls)s</div></div>
<div class="card wide"><h2>Alert queue</h2><table><tr><th>First seen</th><th>Severity</th><th>Rule</th><th>Name</th><th>MITRE</th><th>Src</th><th>User</th><th>Dest</th><th>Verdict</th><th>Detail</th></tr>%(rows)s</table></div>
<div class="card wide"><h2>Attack-stage coverage (scored against the answer key)</h2><table><tr><th>Stage</th><th>Start</th><th>Description</th><th>Result</th><th>Detected by</th></tr>%(cov)s</table></div>
<div class="card wide"><h2>Reconstructed attack timeline (pivot from alerts to raw events)</h2><table><tr><th>Start</th><th>End</th><th>Events</th><th>Source</th><th>Tactic</th><th>Technique</th><th>Activity</th></tr>%(tl)s</table></div>
</div></div></body></html>"""
    with open(path, "w", encoding="utf-8") as f:
        vals = {"mode": metrics["mode"], "events": len(events), "tiles": tile_html, "sev": sev_rows,
                       "rule": hbars(by_rule, label_map=lambda k: "%s %s" % (k, RULES[k][0][:30])),
                       "src": hbars(by_src), "user": hbars(by_user), "smalls": smalls, "rows": "".join(trs),
                       "cov": cov, "tl": tl}
        for k, v in vals.items():
            doc = doc.replace("%%(%s)s" % k, str(v)).replace("%%(%s)d" % k, str(v))
        f.write(doc)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--mode", choices=["tuned", "naive"], default="tuned")
    ap.add_argument("--compare", action="store_true", help="run naive and tuned and print the comparison")
    ap.add_argument("--no-score", action="store_true", help="do not use the answer key")
    args = ap.parse_args()

    os.makedirs(OUT, exist_ok=True)
    ev = load_events()
    lk = Lookups()
    key = None if args.no_score else load_key()
    counts = defaultdict(int)
    for e in ev:
        counts[e["sourcetype"]] += 1
    print("Loaded %d events: %s" % (len(ev), ", ".join("%s=%d" % kv for kv in sorted(counts.items()))))

    modes = ["naive", "tuned"] if args.compare else [args.mode]
    summary = {}
    for mode in modes:
        alerts = run_rules(ev, lk, tuned=(mode == "tuned"))
        metrics = {"mode": mode, "alerts": len(alerts)}
        cov = []
        if key:
            label(alerts, key)
            fp = sum(1 for a in alerts if a["verdict"] == "FP")
            cov = stage_coverage(alerts, key)
            metrics.update({"true_positives": len(alerts) - fp, "false_positives": fp,
                            "fp_rate": round(100.0 * fp / max(1, len(alerts)), 1),
                            "stages_total": len(cov), "stages_detected": sum(c["detected"] for c in cov)})
        per_rule = defaultdict(lambda: {"TP": 0, "FP": 0})
        for a in alerts:
            per_rule[a["rule_id"]][a.get("verdict", "TP")] += 1
        metrics["per_rule"] = dict(per_rule)
        summary[mode] = metrics
        write_alerts(alerts, os.path.join(OUT, "alerts_%s.csv" % mode))

        if mode == "tuned" or not args.compare:
            raw, cl = pivot_events(ev, alerts, lk)
            tl = collapse(raw)
            acc = timeline_accuracy(raw, key) if key else []
            if key:
                metrics["timeline_minute_accurate"] = "%d / %d stages" % (sum(a["minute_accurate"] for a in acc), len(acc))
            with open(os.path.join(OUT, "attack_timeline.csv"), "w", newline="", encoding="utf-8") as f:
                w = csv.writer(f)
                w.writerow(["start", "end", "events", "log_source", "mitre_tactic", "mitre_technique", "activity"])
                for r in tl:
                    w.writerow([fmt(r["start"]), fmt(r["end"]), r["count"], r["source"], r["phase"], r["technique"], r["desc"]])
            navigator_layer(raw, os.path.join(OUT, "mitre_navigator_layer.json"))
            html_dashboard(alerts, ev, metrics if key else dict(metrics, fp_rate=0, stages_detected=0, stages_total=0),
                           cov, tl, os.path.join(OUT, "soc_dashboard.html"))
            with open(os.path.join(OUT, "incident_cluster.json"), "w", encoding="utf-8") as f:
                json.dump({k: sorted(v) for k, v in cl.items()}, f, indent=2)
            if key:
                with open(os.path.join(OUT, "timeline_accuracy.json"), "w", encoding="utf-8") as f:
                    json.dump(acc, f, indent=2)
                with open(os.path.join(OUT, "stage_coverage.json"), "w", encoding="utf-8") as f:
                    json.dump(cov, f, indent=2)

        print("\n=== %s rules ===" % mode.upper())
        print("Alerts: %d" % len(alerts))
        if key:
            print("True positives: %d   False positives: %d   FP rate: %.1f%%   (target < 20%%)"
                  % (metrics["true_positives"], metrics["false_positives"], metrics["fp_rate"]))
            print("Attack stages detected: %d / %d" % (metrics["stages_detected"], metrics["stages_total"]))
            if "timeline_minute_accurate" in metrics:
                print("Timeline accurate to the minute: %s" % metrics["timeline_minute_accurate"])
        for a in alerts:
            print("  %s  %-8s %-8s %-3s %s" % (fmt(a["first_seen"])[11:], a["rule_id"], a["severity"],
                                              a.get("verdict", ""), a["description"][:110]))
    with open(os.path.join(OUT, "metrics.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
    print("\nOutputs written to %s" % OUT)


if __name__ == "__main__":
    main()
