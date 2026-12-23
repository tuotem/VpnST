#!/bin/bash
# Builds a self-contained OpenVPN binary (static OpenSSL, LZ4 and LZO).
# Usage: build-macos.sh [arm64|x86_64|universal]   (default: this Mac's CPU)
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
source "$HERE/versions.sh"
CACHE="$HERE/cache"; BUILD="$HERE/build"; DIST="$HERE/dist"
export MACOSX_DEPLOYMENT_TARGET=13.0
# Root-only locations owned by the helper. No spaces: OpenVPN splits this path.
RUNTIME=/Library/PrivilegedHelperTools/VpnST
mkdir -p "$CACHE" "$BUILD" "$DIST"

fetch() { # url sha256
  local file="$CACHE/$(basename "$1")"
  [ -f "$file" ] || curl -fsSL -o "$file" "$1"
  echo "$2  $file" | shasum -a 256 -c - >/dev/null || { echo "Hash mismatch: $file" >&2; exit 1; }
}

run() { # logfile command...
  local log="$1"; shift
  "$@" >>"$log" 2>&1 || { echo "FAILED: $* (log: $log)" >&2; tail -30 "$log" >&2; return 1; }
}

build_arch() { (
  set -euo pipefail
  local arch="$1" jobs="$2" host ossl
  case "$arch" in
    arm64)  host=aarch64-apple-darwin; ossl=darwin64-arm64-cc ;;
    x86_64) host=x86_64-apple-darwin;  ossl=darwin64-x86_64-cc ;;
    *) echo "Unknown architecture: $arch" >&2; exit 2 ;;
  esac
  local root="$BUILD/$arch" prefix="$BUILD/$arch/prefix"
  rm -rf "$root"; mkdir -p "$root" "$prefix"
  for p in "openvpn-$OPENVPN_VERSION" "openssl-$OPENSSL_VERSION" "lz4-$LZ4_VERSION" "lzo-$LZO_VERSION"; do
    tar -xzf "$CACHE/$p.tar.gz" -C "$root"
  done
  local flags="-arch $arch -O2 -mmacosx-version-min=$MACOSX_DEPLOYMENT_TARGET -fstack-protector-strong"

  ( cd "$root/openssl-$OPENSSL_VERSION"
    # OPENSSLDIR is a root-only path, so no user can plant an openssl.cnf.
    run "$root/openssl.log" ./Configure "$ossl" no-shared no-module no-dso no-engine no-tests no-docs no-apps \
      --prefix="$prefix" --libdir=lib --openssldir="$RUNTIME/ssl" "-mmacosx-version-min=$MACOSX_DEPLOYMENT_TARGET"
    run "$root/openssl.log" make -j"$jobs" build_libs
    run "$root/openssl.log" make install_dev ) & local p1=$!
  ( cd "$root/lz4-$LZ4_VERSION/lib"
    run "$root/lz4.log" make -j2 liblz4.a CFLAGS="$flags"
    mkdir -p "$prefix/include" "$prefix/lib"
    cp lz4.h "$prefix/include/"; cp liblz4.a "$prefix/lib/" ) & local p2=$!
  ( cd "$root/lzo-$LZO_VERSION"
    run "$root/lzo.log" ./configure --host="$host" --prefix="$prefix" --disable-shared --enable-static CFLAGS="$flags"
    run "$root/lzo.log" make -j2
    run "$root/lzo.log" make install ) & local p3=$!
  wait $p1; wait $p2; wait $p3

  cd "$root/openvpn-$OPENVPN_VERSION"
  run "$root/openvpn.log" ./configure --host="$host" --disable-plugins --disable-pkcs11 --disable-debug \
    --disable-dependency-tracking SCRIPTDIR="$RUNTIME/bin" CFLAGS="$flags" LDFLAGS="-arch $arch" \
    OPENSSL_CFLAGS="-I$prefix/include" OPENSSL_LIBS="-L$prefix/lib -lssl -lcrypto" \
    LZ4_CFLAGS="-I$prefix/include" LZ4_LIBS="-L$prefix/lib -llz4" \
    LZO_CFLAGS="-I$prefix/include" LZO_LIBS="-L$prefix/lib -llzo2"
  run "$root/openvpn.log" make -j"$jobs"
  cp src/openvpn/openvpn "$root/openvpn"
  strip "$root/openvpn"
  echo "Built $arch"
) }

fetch "$OPENVPN_URL" "$OPENVPN_SHA256"
fetch "$OPENSSL_URL" "$OPENSSL_SHA256"
fetch "$LZ4_URL" "$LZ4_SHA256"
fetch "$LZO_URL" "$LZO_SHA256"

MODE="${1:-$(uname -m)}"; CPUS="$(sysctl -n hw.ncpu)"
if [ "$MODE" = universal ]; then
  half=$(( CPUS > 3 ? CPUS / 2 : 1 ))
  build_arch arm64 "$half" & a=$!
  build_arch x86_64 "$half" & b=$!
  wait $a; wait $b
  lipo -create "$BUILD/arm64/openvpn" "$BUILD/x86_64/openvpn" -output "$DIST/openvpn"
else
  build_arch "$MODE" "$CPUS"
  cp "$BUILD/$MODE/openvpn" "$DIST/openvpn"
fi

if otool -L "$DIST/openvpn" | grep -E '^\s' | grep -vE '/usr/lib/|/System/Library/'; then
  echo "OpenVPN links to a library outside the system" >&2; exit 1
fi
# Signed here because the helper pins the hash of the final, signed file.
codesign --force --options runtime --identifier com.vpnst.openvpn \
  ${VPNST_SIGN_IDENTITY:+--timestamp} --sign "${VPNST_SIGN_IDENTITY:--}" "$DIST/openvpn"
echo "Ready: $DIST/openvpn ($(lipo -archs "$DIST/openvpn"))"
