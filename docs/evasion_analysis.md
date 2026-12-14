# How an attacker could evade my best rule

**Best rule: ESG-R07 Suspicious PowerShell.** It is the highest-value single detection in this lab. It caught the moment the attacker turned stolen credentials into code execution on FS-ESG01. It reads **script block logging (EventID 4104)**, which records the script *after* PowerShell decodes it, so base64 `-EncodedCommand` does not hide anything. After tuning it produced 0 false positives (6 before).

What the rule does: it alerts when a 4104 script block or a 4688 `powershell.exe` command line contains `-enc`, `IEX` / `Invoke-Expression`, `DownloadString` / `DownloadFile`, `Net.WebClient`, `-w hidden`, `-nop`, `Bypass` or `FromBase64String`. The only exclusion is 4688 events whose parent is `CcmExec.exe` **and** whose user is `SYSTEM` (SCCM).

## Evasion techniques, and how to close each gap

| # | Evasion | Why it beats R07 | Countermeasure |
|---|---|---|---|
| 1 | **String obfuscation**: `iex` → `&('I'+'EX')`, `'Down'+'loadString'`, `.("{1}{0}" -f 'X','IE')`, tick marks (`Dow``nloadString`), `[char]` arrays | R07 matches literal keywords. 4104 logs the text as written, and the concatenated form does not contain `DownloadString`. | Add obfuscation-shape detection: high density of `+`, `` ` ``, `-f`, `[char]`, `-join`. Score entropy or length of script blocks. Rely on **AMSI**, which sees the de-obfuscated buffer. Watch for *nested* 4104 blocks (an invoked string is logged again as its own block once it executes). |
| 2 | **Avoid PowerShell completely**: `certutil -urlcache -f`, `bitsadmin /transfer`, `curl.exe`, `mshta`, `rundll32`, `regsvr32 /i:http` (LOLBins) | No `powershell.exe`, no 4104 | A companion rule on 4688 / Sysmon EID 1 for LOLBins with URLs in the command line, plus egress alerts for servers talking to new external IPs (R11 already alerted on the exfil leg). |
| 3 | **PowerShell v2 downgrade** (`powershell -version 2`) | v2 has no script block logging or AMSI | Remove the "Windows PowerShell 2.0 Engine" feature. Alert on `-version 2` / `-v 2` in 4688 and on EID 400 `EngineVersion=2`. |
| 4 | **Turn logging off first**: set `EnableScriptBlockLogging=0` in the registry, or patch AMSI / ETW in memory | No 4104 events are produced | Alert on registry changes under `HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell` (Sysmon EID 13). Detect AMSI-bypass strings (`AmsiUtils`, `amsiInitFailed`) - these appear in the 4104 *of the bypass itself*. Alert when a busy host suddenly stops sending 4104 (heartbeat / "missing data" search). |
| 5 | **Unmanaged PowerShell**: load `System.Management.Automation.dll` into another process (e.g. a C# loader, Cobalt Strike `powerpick`) | No `powershell.exe`, so the 4688 half of R07 is blind. 4104 is often still logged, but under a different host process | Key the rule on 4104 alone (already does). Add Sysmon EID 7 (image load of `System.Management.Automation.dll` by non-PowerShell processes). |
| 6 | **Hide behind the exclusion**: run the payload as SYSTEM with `CcmExec.exe` as parent (PPID spoofing, or abusing a real SCCM deployment) | The tuned exclusion skips that 4688 event | The exclusion only drops the *4688* event; the decoded **4104** content is still inspected, so the cradle is still caught. Better still: restrict the exclusion to the exact SCCM script hash or a signed script path, and alert when an excluded parent launches something unusual. |
| 7 | **Use a different web client**: `Invoke-WebRequest`, `iwr`, `irm`, `[System.Net.Http.HttpClient]`, `Start-BitsTransfer` | Not in the keyword list | Extend the list, and alert on *any* PowerShell network activity to a non-allow-listed destination by joining with firewall logs (`src=host`, 4104 time ± 5 s). |
| 8 | **Stay quiet and slow**: one short command, no `-w hidden`, no `-enc` | Fewer indicators to match | Behaviour baselining: alert on PowerShell run by a user who has never run it on that server before (rahul.mehta had never used PowerShell on FS-ESG01), and on PowerShell inside an RDP session that came from a VPN address. |

## The point of defence in depth

The attacker in IR-2026-1118-01 could have dodged R07 with technique 1 or 2. They would still have been caught by **ten other rules**: R01–R04 and R06 before execution, R08–R11 after. R12 would still have linked rahul.mehta across ≥3 tactics. No single rule has to be unbeatable. Evading every rule at once means changing behaviour at every stage (no brute force, no foreign IP, no bulk download, no new admin, no large upload), which slows the attacker down enough for people to catch them.

## Other rules: the weak spot in one line each

| Rule | Easiest evasion | Hardening idea |
|---|---|---|
| R01 web brute force | Low-and-slow guessing (< 20 per 5 min per IP) or rotating residential proxies | Count failures per **target user** across all IPs over 1 h; enforce lockout / MFA |
| R02 recon | Slow scan, < 30 errors per 5 min | Daily count of distinct 4xx paths per IP; honeypot paths (`/.env`) that alert on one hit |
| R03 bulk download | Download 15 docs per 30 min over a day | Daily volume per user vs. that user's 30-day baseline (z-score) |
| R04 / R05 brute force | Password spraying (1 try per account) | Count distinct target accounts per source; impossible-logon (password auth where keys are normal) |
| R06 new country | VPS or proxy inside India | ASN / hosting-provider reputation, new-device fingerprint, impossible travel |
| R08 privilege escalation | Add to a group not on the privileged list, or use an existing admin | Keep `privileged_groups` complete (include nested groups); alert on 4672 for accounts that rarely get it |
| R09 sudo abuse | `sudo -i` once, then run everything inside the root shell | Alert on any interactive root shell by non-admins; auditd `execve` logging |
| R10 log cleared | Stop the event log service, or delete only selected records (EventLog tampering tools) | Alert on missing data (heartbeat), EID 1100 / service stop, Sysmon EID 1 for `wevtutil` |
| R11 large outbound | Exfiltrate 90 MB per 15 min, or through an allow-listed cloud service | Daily per-host egress baseline; inspect SaaS uploads (CASB / proxy) |
| R12 correlation | Use a different account at each stage so no single user reaches 3 tactics | Correlate on host and source IP too, not only user |
