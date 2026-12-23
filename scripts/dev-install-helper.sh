#!/bin/bash
# Development and preview builds: installs the helper without an Apple
# Developer account.
# It trusts one exact app build, so run it again after each build or update.
#   install-helper.sh [path to VpnST.app]
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
APP="${1:-$ROOT/target/debug/bundle/macos/VpnST.app}"
[ -n "${1:-}" ] || [ -d "$APP" ] || APP=/Applications/VpnST.app
[ -d "$APP" ] || { echo "VpnST.app was not found. Move it to Applications, or build it with scripts/build-macos.sh dev" >&2; exit 1; }
[ "$(id -u)" = 0 ] || exec sudo "$0" "$APP"

BASE=/Library/PrivilegedHelperTools/VpnST
PLIST=/Library/LaunchDaemons/com.vpnst.helper.plist
HASH="$(codesign -dvvv "$APP" 2>&1 | sed -n 's/^CDHash=//p')"
[[ "$HASH" =~ ^[0-9a-f]{40}$ ]] || { echo "The app has no code signature" >&2; exit 1; }

launchctl bootout system/com.vpnst.helper 2>/dev/null && sleep 1 || true
install -d -o root -g wheel -m 755 /Library/PrivilegedHelperTools "$BASE" "$BASE/source"
for f in vpnst-helper openvpn dns-updown; do
  install -o root -g wheel -m 755 "$APP/Contents/MacOS/$f" "$BASE/source/$f"
  # You allowed these files by running this script with your password.
  xattr -d com.apple.quarantine "$BASE/source/$f" 2>/dev/null || true
done
REQ="$(mktemp)"; echo "identifier \"com.vpnst.app\" and cdhash H\"$HASH\"" > "$REQ"
install -o root -g wheel -m 644 "$REQ" "$BASE/dev-client-requirement"; rm -f "$REQ"

cat > "$PLIST" <<P
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>com.vpnst.helper</string>
<key>Program</key><string>$BASE/source/vpnst-helper</string>
<key>MachServices</key><dict><key>com.vpnst.helper</key><true/></dict>
<key>RunAtLoad</key><true/>
<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
<key>StandardErrorPath</key><string>/var/log/vpnst-helper.log</string>
</dict></plist>
P
chown root:wheel "$PLIST"; chmod 644 "$PLIST"
launchctl bootstrap system "$PLIST"
sleep 1
launchctl print system/com.vpnst.helper | grep -E "state|last exit" || true
echo "Helper installed. Open: $APP"
