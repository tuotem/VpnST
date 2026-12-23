#!/bin/bash
# Runs the real app, helper and a local OpenVPN server without root.
# It uses OpenVPN's "null" device, so no network setting changes and no traffic
# goes through the VPN. Use it to try the interface and the login steps.
#   scripts/dev-test-lab.sh start | stop
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; LAB="/tmp/vpnst-lab-$(id -u)"
APP="${VPNST_LAB_APP:-$ROOT/target/debug/bundle/macos/VpnST.app}/Contents/MacOS"
DOMAIN="gui/$(id -u)"; PORT=21194

stop() {
  for n in app server; do [ -f "$LAB/$n.pid" ] && kill "$(cat "$LAB/$n.pid")" 2>/dev/null || true; done
  launchctl bootout "$DOMAIN/com.vpnst.helper" 2>/dev/null || true
  # Imported profiles stay, because they may be the only copy.
  [ ! -d "$LAB" ] || find "$LAB" -mindepth 1 -maxdepth 1 ! -name data -exec rm -rf {} +
}
[ "${1:-}" = stop ] && { stop; echo "Lab stopped."; exit; }
[ "${1:-}" = start ] || { echo "Use: $0 start|stop" >&2; exit 2; }
[ -x "$APP/vpnst-app" ] || { echo "Build the app first: scripts/build-macos.sh dev" >&2; exit 1; }
[ -e /Library/LaunchDaemons/com.vpnst.helper.plist ] && echo "Note: the installed helper is not used by the lab."
stop; mkdir -p -m 700 "$LAB"; cd "$LAB"

ssl() { /usr/bin/openssl "$@" 2>>ssl.log; }
ssl ecparam -name prime256v1 -genkey -noout -out ca.key
ssl req -x509 -sha256 -new -key ca.key -subj "/CN=VpnST lab" -days 30 -out ca.crt
for n in server client; do
  printf 'extendedKeyUsage=%sAuth\nkeyUsage=digitalSignature\n' "$n" > $n.ext
  ssl ecparam -name prime256v1 -genkey -noout -out $n.ec
  ssl pkcs8 -topk8 -nocrypt -in $n.ec -out $n.key
  ssl req -sha256 -new -key $n.key -subj "/CN=$n" -out $n.csr
  ssl x509 -req -sha256 -in $n.csr -CA ca.crt -CAkey ca.key -set_serial 7 -days 30 -extfile $n.ext -out $n.crt
done
cat > verify.sh <<'V'
#!/bin/sh
[ "$username" = alice ] && [ "$password" = correct ]
V
chmod +x verify.sh
"$APP/openvpn" --dev null --topology subnet --server 10.29.41.0 255.255.255.0 --ca ca.crt --cert server.crt \
  --key server.key --dh none --local 127.0.0.1 --lport $PORT --proto udp --ifconfig-noexec --route-noexec \
  --keepalive 5 20 --script-security 3 --auth-user-pass-verify ./verify.sh via-env > server.log 2>&1 &
echo $! > server.pid

mkdir profile
cp ca.crt client.crt client.key profile/
cat > "profile/Lab server.ovpn" <<P
client
dev tun
proto udp
remote 127.0.0.1 $PORT
nobind
persist-key
remote-cert-tls server
auth-user-pass
ca ca.crt
cert client.crt
key client.key
P
sed 's/^persist-key/up \/bin\/sh/' "profile/Lab server.ovpn" > "profile/Unsafe.ovpn"

cat > helper.plist <<P
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>com.vpnst.helper</string>
<key>ProgramArguments</key><array><string>$APP/vpnst-helper</string><string>--test-base=/private$LAB/base</string></array>
<key>MachServices</key><dict><key>com.vpnst.helper</key><true/></dict>
<key>RunAtLoad</key><true/>
<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
<key>ThrottleInterval</key><integer>1</integer>
<key>StandardErrorPath</key><string>$LAB/helper.log</string>
</dict></plist>
P
launchctl bootstrap "$DOMAIN" helper.plist
VPNST_TEST_HELPER=1 VPNST_TEST_DATA="$LAB/data" "$APP/vpnst-app" > app.log 2>&1 &
echo $! > app.pid
echo "Import: $LAB/profile/Lab server.ovpn   (user: alice, password: correct)"
echo "Profiles imported in the lab stay in $LAB/data until you delete them or restart the Mac."
echo "Stop with: scripts/dev-test-lab.sh stop"
