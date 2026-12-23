#!/bin/bash
# Builds VpnST.app.
#   scripts/build-macos.sh dev      ad-hoc signed, for this Mac only
#   scripts/build-macos.sh preview  like dev, but optimized, for test downloads
#   scripts/build-macos.sh release  needs VPNST_SIGN_IDENTITY and VPNST_TEAM_ID
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; cd "$ROOT"
[ -d /opt/homebrew/opt/rustup/bin ] && export PATH="/opt/homebrew/opt/rustup/bin:$PATH"
MODE="${1:-dev}"; export MACOSX_DEPLOYMENT_TARGET=13.0
TRIPLE="$(rustc -vV | sed -n 's/^host: //p')"
IDENTITY="${VPNST_SIGN_IDENTITY:--}"; STAMP=()
case "$MODE" in
  dev)     OUT=target/debug;   CARGO=(); TAURI=(--debug); HELPER_FEATURES=(--features dev); APP_FEATURES=(--features dev) ;;
  preview) OUT=target/release; CARGO=(--release); TAURI=(); HELPER_FEATURES=(--features dev); APP_FEATURES=(--features dev)
           # Keeps the folder names of this Mac out of the download.
           export RUSTFLAGS="--remap-path-prefix=$HOME/.cargo=/cargo --remap-path-prefix=$ROOT=/vpnst --remap-path-prefix=$HOME=/home" ;;
  release) OUT=target/release; CARGO=(--release); TAURI=(); HELPER_FEATURES=(); APP_FEATURES=()
           : "${VPNST_SIGN_IDENTITY:?Set your Developer ID Application identity}" "${VPNST_TEAM_ID:?Set your Apple Team ID}"
           export VPNST_TEAM_ID; STAMP=(--timestamp) ;;
  *) echo "Use: $0 [dev|preview|release]" >&2; exit 2 ;;
esac
sign() { codesign --force --options runtime ${STAMP[@]+"${STAMP[@]}"} --sign "$IDENTITY" "$@"; }

OPENVPN=third_party/openvpn/dist/openvpn
[ -x "$OPENVPN" ] || third_party/openvpn/build-macos.sh
BIN=apps/desktop/src-tauri/binaries; mkdir -p "$BIN"

# The helper contains the hashes of the exact files it may run, so those files
# are signed first and never signed again.
cp "$OPENVPN" "$BIN/openvpn-$TRIPLE"
sign --identifier com.vpnst.openvpn "$BIN/openvpn-$TRIPLE"
cargo build -p vpnst-dns-hook ${CARGO[@]+"${CARGO[@]}"}
cp "$OUT/dns-updown" "$BIN/dns-updown-$TRIPLE"
sign --identifier com.vpnst.dns-updown "$BIN/dns-updown-$TRIPLE"
VPNST_OPENVPN_SHA256="$(shasum -a 256 "$BIN/openvpn-$TRIPLE" | cut -d' ' -f1)"
VPNST_DNS_HOOK_SHA256="$(shasum -a 256 "$BIN/dns-updown-$TRIPLE" | cut -d' ' -f1)"
export VPNST_OPENVPN_SHA256 VPNST_DNS_HOOK_SHA256
cargo build -p vpnst-helper ${CARGO[@]+"${CARGO[@]}"} ${HELPER_FEATURES[@]+"${HELPER_FEATURES[@]}"}
cp "$OUT/vpnst-helper" "$BIN/vpnst-helper-$TRIPLE"
sign --identifier com.vpnst.helper "$BIN/vpnst-helper-$TRIPLE"

( cd apps/desktop
  [ -d node_modules ] || npm ci
  npx tauri build --bundles app --no-sign ${TAURI[@]+"${TAURI[@]}"} ${APP_FEATURES[@]+"${APP_FEATURES[@]}"} )
APP="$OUT/bundle/macos/VpnST.app"
sign --identifier com.vpnst.app "$APP"
codesign --verify --strict --deep "$APP"
for f in openvpn dns-updown; do
  cmp "$BIN/$f-$TRIPLE" "$APP/Contents/MacOS/$f" || { echo "$f changed while bundling" >&2; exit 1; }
done
echo "Ready: $ROOT/$APP"
