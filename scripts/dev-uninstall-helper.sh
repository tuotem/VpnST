#!/bin/bash
# Removes everything that dev-install-helper.sh and the helper created.
set -euo pipefail
[ "$(id -u)" = 0 ] || exec sudo "$0"
# The helper disconnects and restores the network when it is stopped.
launchctl bootout system/com.vpnst.helper 2>/dev/null || true
for _ in $(seq 20); do pgrep -f /Library/PrivilegedHelperTools/VpnST/ >/dev/null || break; sleep 1; done
if [ -e /Library/PrivilegedHelperTools/VpnST/state/journal.json ]; then
  echo "The helper has not restored the network yet. Restart the Mac, then run this again." >&2; exit 1
fi
rm -f /Library/LaunchDaemons/com.vpnst.helper.plist /var/log/vpnst-helper.log
rm -rf /Library/PrivilegedHelperTools/VpnST
echo "Helper removed."
