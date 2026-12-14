<#
 ESG SOC Lab - load the four lab log files into Splunk (index "esg").
 Run in PowerShell AFTER the esg_soc_app is installed and Splunk restarted.

 Example:
   powershell -ExecutionPolicy Bypass -File .\splunk\load_data.ps1 -User admin -Password 'YourPassword'
#>
param(
  [string]$SplunkHome = "C:\Program Files\Splunk",
  [string]$User = "admin",
  [Parameter(Mandatory=$true)][string]$Password,
  [string]$LabRoot = (Resolve-Path "$PSScriptRoot\..").Path
)
$splunk = Join-Path $SplunkHome "bin\splunk.exe"
if (-not (Test-Path $splunk)) { Write-Error "splunk.exe not found at $splunk - pass -SplunkHome"; exit 1 }

$files = @(
  @{ file = "data\logs\windows_security.json"; st = "esg:winsec";     host = "FS-ESG01-and-workstations" },
  @{ file = "data\logs\linux_auth.log";        st = "esg:linux_auth"; host = "linux-servers" },
  @{ file = "data\logs\web_access.log";        st = "esg:web";        host = "esg-web01" },
  @{ file = "data\logs\firewall.log";          st = "esg:firewall";   host = "fw-edge01" }
)
foreach ($f in $files) {
  $path = Join-Path $LabRoot $f.file
  Write-Host "Loading $path as $($f.st) ..." -ForegroundColor Cyan
  & $splunk add oneshot "$path" -index esg -sourcetype $f.st -host $f.host -auth "${User}:${Password}"
}
Write-Host "`nDone. Wait ~1 minute, then run in Splunk search:  index=esg | stats count by sourcetype" -ForegroundColor Green
Write-Host "Expected: esg:firewall 10663, esg:web 7981, esg:winsec 3019, esg:linux_auth 931 (total 22594)"
