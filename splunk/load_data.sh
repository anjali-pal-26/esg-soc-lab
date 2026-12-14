#!/usr/bin/env bash
# ESG SOC Lab - load the lab logs into Splunk on Linux/macOS.
# Usage: ./splunk/load_data.sh admin 'YourPassword' [/opt/splunk]
set -euo pipefail
USER_NAME="${1:?admin user}"; PASS="${2:?password}"; SPLUNK_HOME="${3:-/opt/splunk}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
load() { echo "Loading $1 as $2"; "$SPLUNK_HOME/bin/splunk" add oneshot "$ROOT/$1" -index esg -sourcetype "$2" -host "$3" -auth "$USER_NAME:$PASS"; }
load data/logs/windows_security.json esg:winsec FS-ESG01-and-workstations
load data/logs/linux_auth.log        esg:linux_auth linux-servers
load data/logs/web_access.log        esg:web esg-web01
load data/logs/firewall.log          esg:firewall fw-edge01
echo "Expected: esg:firewall 10663, esg:web 7981, esg:winsec 3019, esg:linux_auth 931"
