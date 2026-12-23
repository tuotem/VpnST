#!/bin/bash
# Puts an unpacked test release into a disk image with a link to Applications.
#   scripts/make-dmg.sh <release folder> <output.dmg>
set -euo pipefail
FROM="${1:?Use: $0 <release folder> <output.dmg>}"; OUT="${2:?Use: $0 <release folder> <output.dmg>}"
codesign --verify --strict --deep "$FROM/VpnST.app"
STAGE="$(mktemp -d)"; trap 'rm -rf "$STAGE"' EXIT
ditto --norsrc "$FROM" "$STAGE/VpnST"
ln -s /Applications "$STAGE/VpnST/Applications"
hdiutil create -quiet -ov -volname VpnST -fs HFS+ -format UDZO -srcfolder "$STAGE/VpnST" "$OUT"
hdiutil verify -quiet "$OUT"
