#!/bin/bash
# Makes the files for a GitHub test release from a committed version.
#   scripts/package-preview.sh v0.1.0-alpha.1 [output folder]
# It builds a clean copy of that commit, so local files cannot get into it.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; cd "$ROOT"
TAG="${1:?Use: $0 <tag> [output folder]}"; OUT="${2:-$ROOT/target/preview}"
[[ "$TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+-[a-z0-9.]+$ ]] || { echo "Use a tag like v0.1.0-alpha.1" >&2; exit 2; }
[ "$(uname -m)" = arm64 ] || { echo "Run this on a Mac with Apple silicon" >&2; exit 1; }
[ -z "$(git status --porcelain)" ] || { echo "Commit your changes first" >&2; exit 1; }
[ -d /opt/homebrew/opt/rustup/bin ] && export PATH="/opt/homebrew/opt/rustup/bin:$PATH"

SRC=/private/tmp/vpnst-build; NAME="VpnST-${TAG#v}-macos-arm64"
# The fixed folder keeps private paths out of the OpenVPN binary.
mkdir "$SRC" 2>/dev/null || { echo "$SRC already exists. Check it and remove it first." >&2; exit 1; }
trap 'rm -rf "$SRC"' EXIT
git archive HEAD | tar -x -C "$SRC"
( cd "$SRC/apps/desktop" && npm ci --no-audit --no-fund )
( cd "$SRC" && python3 scripts/third-party-notices.py aarch64-apple-darwin > licenses/THIRD-PARTY.txt )
( cd "$SRC" && scripts/build-macos.sh preview )

P="$SRC/package/$NAME"; mkdir -p "$P" "$OUT"
ditto "$SRC/target/release/bundle/macos/VpnST.app" "$P/VpnST.app"
cp "$SRC/scripts/dev-install-helper.sh" "$P/install-helper.sh"
cp "$SRC/scripts/dev-uninstall-helper.sh" "$P/uninstall-helper.sh"
cp "$SRC/packaging/macos/README.txt" "$P/README.txt"
for f in "$P"/VpnST.app/Contents/MacOS/*; do
  if strings -a "$f" | grep -F "$HOME" >&2; then echo "$f contains a private path" >&2; exit 1; fi
done
codesign --verify --strict --deep "$P/VpnST.app"

rm -f "$OUT/$NAME.zip" "$OUT/$NAME.dmg" "$OUT/third-party-sources.tar" "$OUT/SHA256SUMS.txt"
ditto -c -k --keepParent --norsrc "$P" "$OUT/$NAME.zip"
scripts/make-dmg.sh "$P" "$OUT/$NAME.dmg"
# The GPL asks for the exact source of the bundled programs.
tar -cf "$OUT/third-party-sources.tar" -C "$SRC/third_party/openvpn" build-macos.sh versions.sh cache
( cd "$OUT" && shasum -a 256 "$NAME.dmg" "$NAME.zip" third-party-sources.tar > SHA256SUMS.txt && cat SHA256SUMS.txt )
