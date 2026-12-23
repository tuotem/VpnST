# Phase 1: run, test and check (macOS)

Run every command from the project folder.

## Build and install

1. Quit VpnST if it is open.
2. Build the app: `scripts/build-macos.sh dev`
3. Install the helper (asks for your Mac password): `scripts/dev-install-helper.sh`
4. Open the app: `open target/debug/bundle/macos/VpnST.app`

Repeat step 3 after every build. The helper trusts one exact app build, so a new build is refused until then.

The **Install helper** button works only in signed release builds. In this build it tells you to use the script.

Remove the helper: `scripts/dev-uninstall-helper.sh`

## Try it without a VPN server

`scripts/dev-test-lab.sh start` opens the app with a local test server. It needs no administrator rights, changes no network settings and carries no traffic. It prints the profile and the test login. Stop it with `scripts/dev-test-lab.sh stop`.

## Automated tests

If `cargo` is not found, first run `export PATH="/opt/homebrew/opt/rustup/bin:$PATH"`.

| Command | Covers |
|---|---|
| `cargo test --workspace --exclude vpnst-app` | Profile rules, messages, log redaction, DNS restore, logins against a real local OpenVPN server, crashes |
| `cargo test -p vpnst-app --features dev` | Profile storage, lost-session warning |
| `(cd apps/desktop && npm test)` | Interface |

## Manual checklist

Use a real `.ovpn` profile. Before you connect, save the normal state to compare with later:

`scutil --dns > /tmp/dns-before.txt; netstat -rn > /tmp/routes-before.txt`

"Restored" below means that `scutil --dns` and `netstat -rn` match those files again, apart from entries that change by themselves.

| # | Check | Steps | Expected in Phase 1 |
|---|---|---|---|
| 1 | Connect | Import, connect, sign in | "Connected" with a VPN address. A website that shows your IP shows the VPN's, if the profile sends all traffic through it. |
| 2 | Disconnect | Click Disconnect | Restored |
| 3 | Wrong password | Enter a wrong password, then the right one | A clear message, username kept, second try connects. The log shows no password. |
| 4 | DNS leak | Connected, run `scutil --dns`, then run a DNS leak test website | Resolver 1 is the VPN's DNS. The website lists only the VPN's DNS. **Nothing blocks other DNS yet**, so an app that uses its own DNS server can bypass it. |
| 5 | IPv6 leak | Connected, open a website that shows your IPv6 address | **Can fail until Phase 4.** If your network has IPv6 and the VPN does not, your real IPv6 address is visible. |
| 6 | Sleep and wake | Connected, sleep for 2 minutes, wake | "Reconnecting", then "Connected". It can take as long as the server's ping timeout, and may ask you to sign in again. Phase 3 makes it immediate. |
| 7 | Network switch | Connected, change to another Wi-Fi network or a phone hotspot | Reconnects, and the VPN's DNS is applied to the new network. After disconnecting, the new network has its own DNS. |
| 8 | App crash | Connected, run `killall -9 vpnst-app` | The tunnel stays for about 60 seconds, then closes. Restored. If you reopen the app sooner, it shows the running session. |
| 9 | OpenVPN crash | Connected, run `sudo killall -9 openvpn` (stops **every** OpenVPN on the Mac) | An error in the app. Restored. |
| 10 | Helper crash | Connected, run `sudo killall -9 vpnst-helper` | The app says that the VPN was disconnected. Restored after some seconds. |
| 11 | Restart | Connected, restart the Mac | Normal internet and DNS after you sign in |
| 12 | Unsafe profile | Add the line `up /bin/sh` to a copy of a profile and import it | Refused, with the line number |
| 13 | Uninstall | Run `scripts/dev-uninstall-helper.sh` | `/Library/PrivilegedHelperTools/VpnST` and `/Library/LaunchDaemons/com.vpnst.helper.plist` are gone |

If the internet does not work after a test, run `scripts/dev-uninstall-helper.sh`, or restart the Mac: the helper restores the network when it starts.

## Not in Phase 1

- Firewall rules, IPv6 blocking and kill switch (Phase 4)
- Saved passwords, menu bar icon, fast reconnect after sleep (Phase 3)
- Closing the window quits the app and disconnects the VPN.
