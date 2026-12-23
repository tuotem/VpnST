# VpnST

A desktop VPN client for macOS that uses the official OpenVPN 2.x program. Import an `.ovpn` file, click Connect, and you are on the VPN. No accounts, no analytics.

> **Early development version.** Do not rely on it for privacy yet. It does not block IPv6 or DNS leaks, and it has no kill switch. Windows is planned but does not work yet.

## What works

- Import `.ovpn` files, including separate certificate and key files. Files with unsafe settings, such as scripts and plugins, are refused.
- Certificate, username and password, and one-time code logins
- VPN address, server, connection time and speed
- A connection log with passwords removed

## Download the test version

Test versions for Macs with Apple silicon are on the [Releases page](https://github.com/tuotem/VpnST/releases). They are not signed by an Apple developer account, so macOS warns you when you open them. Each download has a `README.txt` with the install steps.

## Build and run

You need macOS 13 or later, and:

- Xcode Command Line Tools: `xcode-select --install`
- [Rust](https://rustup.rs)
- [Node.js](https://nodejs.org) 22.12 or later

Then run these in the project folder:

```bash
scripts/build-macos.sh dev
scripts/dev-install-helper.sh
open target/debug/bundle/macos/VpnST.app
```

The first build also downloads and compiles OpenVPN and OpenSSL, so it can take a few minutes. The second command asks for your Mac password, because it installs a small helper that runs as root and changes the network settings. Run it again after every build.

To remove the helper:

```bash
scripts/dev-uninstall-helper.sh
```

Your profiles stay in `~/Library/Application Support/com.vpnst.app` until you delete that folder.

## Tests

```bash
cargo test --workspace --exclude vpnst-app
cargo test -p vpnst-app --features dev
(cd apps/desktop && npm test)
```

The first command needs OpenVPN, so build the app once before you run it.

## Documentation

- [Architecture and security design](docs/ARCHITECTURE.md)
- [Test checklist and known limits](docs/PHASE-1.md)

## License

VpnST is licensed under the [GNU General Public License, version 2](LICENSE) only.

## Third-party software

VpnST builds OpenVPN, OpenSSL, LZ4 and LZO from their official sources. The versions and hashes are in [versions.sh](third_party/openvpn/versions.sh), and the licenses are in [licenses](licenses).

VpnST is not affiliated with or endorsed by OpenVPN Inc. OpenVPN is a trademark of OpenVPN Inc.
