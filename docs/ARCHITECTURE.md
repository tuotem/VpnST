# VpnST architecture

This is the design as approved before Phase 1. Items marked † still need a test.

## Changes since approval

- **Management password:** OpenVPN reads it from `/dev/stdin` through a pipe, because its own `stdin` option needs a terminal. The password still never touches the disk.
- **License:** the whole project, including the app, is GPLv2.
- **CMake** was not needed and is not installed.
- **Lost sessions:** if the helper restarts during a session, the app reports that the VPN was disconnected.
- **Phase 1 has no firewall rules yet.** Leak blocking, IPv6 blocking and the kill switch below are Phase 4 work.

## 1. Architecture

```
┌──────────── normal user ────────────┐      ┌─────────── elevated ────────────┐
│ VpnST app (Tauri 2)                 │      │ vpnst-helper (Rust)             │
│  React UI → Rust core               │ IPC  │  authenticates the caller       │
│  import, profiles, Keychain/CredMan │◄────►│  re-validates the profile       │
│  tray, reconnect policy, log viewer │      │  runs OpenVPN, owns firewall    │
└─────────────────────────────────────┘      └────────────┬────────────────────┘
                                                          │ management interface
                                                 openvpn 2.7.10 (separate process)
```

| | macOS | Windows |
|---|---|---|
| Helper | LaunchDaemon via SMAppService | Windows Service (LocalSystem) |
| App ↔ helper | XPC | Named pipe, local only |
| OpenVPN binary | Universal build from source (no official macOS build) | Official signed `openvpn.exe`, hash-pinned |
| OpenVPN runs as | **root**, needed for utun and routes | **The logged-in user**; the service makes the network changes |
| Management interface | Unix socket + peer UID check + password | 127.0.0.1 + password (no Unix sockets in the Windows build) |
| Driver | Built-in utun | ovpn-dco, with tap-windows6 as fallback |
| Kill switch / leak blocking | `pf`, in our own anchor | Windows Filtering Platform |

**Connect flow**
1. On import, the app parses the file and embeds the referenced certificates and keys.
2. On connect, it sends the profile and credentials to the helper.
3. The helper validates everything again and writes a **new** config from the parsed values. OpenVPN never sees the original file.
4. OpenVPN starts on hold. The helper authenticates, applies protection, then releases it.

**Reconnect:** the helper watches sleep/wake and network changes, then restarts the tunnel with backoff. If a new one-time code is needed, the app asks for it.

## 2. Folder structure

```
vpnst/
├── apps/desktop/
│   ├── src/                 # React: components, pages, hooks, i18n/{en,km}
│   └── src-tauri/           # commands, tray, credential store, IPC client
├── crates/
│   ├── vpnst-profile/       # .ovpn parser, allowlist, config writer
│   ├── vpnst-ipc/           # message types, size limits, versioning
│   ├── vpnst-mgmt/          # management protocol client
│   ├── vpnst-redact/        # removes secrets from logs
│   ├── vpnst-helper/        # src/{session,journal,macos,windows}
│   └── vpnst-dns-hook/      # macOS: replaces OpenVPN's bash DNS script
├── third_party/openvpn/     # pinned versions, hashes, build scripts
├── packaging/{macos,windows}/
├── tests/{fixtures,fuzz,integration}/
├── docs/                    # architecture, threat model, manual checklists
├── licenses/
└── .github/workflows/
```

## 3. Helper security design

**Main rule:** the helper doesn't trust the app. Even a hijacked app can only ask for a validated VPN connection.

**Caller authentication**
- **macOS:** XPC checks the caller's code signature (Team ID + bundle ID). The API exists on macOS 13.
- **Windows:** restricted pipe permissions, remote clients refused, then checks on the caller's process path and signature.
- Only the active desktop user can connect, with one session at a time.
- **Limit:** malware already running as the same Windows user could inject into the app, which is why the main rule matters.

**Commands:** `connect`, `disconnect`, `status`, plus one addition I need, `respond`. It answers a password or one-time code prompt during login. No command accepts a path, an argument or raw OpenVPN options.

**Profile rules**

| Result | Examples |
|---|---|
| Allowed | `remote`, `proto`, `dev tun`, `cipher`, `data-ciphers`, `auth-user-pass`, `remote-cert-tls`, `route`, inline `ca`/`cert`/`key`/`tls-crypt` |
| Dropped, with a notice | `user`, `group`, `verb`, `persist-key` |
| Import rejected, naming the line | `up`, `down`, `route-up`, `plugin`, `script-security`, `log`, `status`, `management`, `config`, and **anything unknown** |

- Importing asks before reading a file outside the `.ovpn` file's folder, so a profile can't quietly pull in your other files.
- OpenVPN runs at `script-security 1`, which blocks user-defined scripts.
- On macOS, OpenVPN 2.7 runs a bash script as root for DNS. I'll build it to call our small signed Rust hook instead.

**Binary safety:** on macOS, the helper copies OpenVPN to a root-only folder and verifies it before running, because administrators can modify `/Applications`.

**Secrets**
- Profiles and keys are readable only by the current user.
- Saved passwords go in Keychain or Credential Manager. One-time codes are never saved.
- The helper keeps credentials in memory only. The management password is random per session and passed through stdin.

**Leaks and recovery**
- **DNS:** on full-tunnel profiles, DNS outside the tunnel is blocked.
- **IPv6:** if a full tunnel has no IPv6, IPv6 is blocked. Split-tunnel profiles keep their normal IPv6.
- **Recovery:** each change is recorded before it is made. The helper undoes leftovers whenever it starts, including after a crash or reboot.

**Kill switch conflict:** "restore after a crash" and "block when the VPN fails" pull in opposite directions. I propose:

| Event | Kill switch on |
|---|---|
| VPN drops or OpenVPN crashes | Stay blocked, reconnect |
| App crashes | Keep the tunnel for 60 seconds, then disconnect and restore |
| Helper crashes or computer reboots | Restore normal internet |

The last row means a short unprotected window is possible.

**Uninstall:** removes our helper, rules and adapters. A driver is removed only if we installed it and nothing else uses it.

## 4. License obligations

This is my engineering reading, not legal advice.

| Component | License | What we must do |
|---|---|---|
| OpenVPN | GPLv2, with OpenSSL and Apache-2.0 linking exceptions | Include the license and notices; provide exact source and build scripts |
| tap-windows6 | GPLv2 | Same |
| LZO, if included | GPL | Same |
| ovpn-dco-win | MIT | Include the notice |
| OpenSSL 3 | Apache-2.0 | Include the license; make its source available too |

- **Source code:** each release will carry the matching source archives beside the installers.
- **Your app's license:** running OpenVPN as a separate process is generally treated as keeping your app separate, so the UI can use any license.
- **The Windows helper is different:** running OpenVPN as a normal user means implementing a protocol defined in a GPLv2-only header. I recommend releasing **the helper as GPLv2** and choosing the app's license freely. If the helper must be closed source, OpenVPN would have to run as SYSTEM, which is weaker.
- **Trademark:** the GPL doesn't cover the OpenVPN name or logo. We'd avoid the logo and state that VpnST isn't affiliated with OpenVPN Inc.

## 5. What could block us

- **This Mac:** Rust and CMake are missing, and I'd install both. Xcode's command line tools are present.
- **Apple signing:** you have no signing certificate. Phase 1 can use a development-only helper installer, but SMAppService and notarization need a paid Apple Developer account to test properly.
- **Windows signing:** Microsoft's Artifact Signing limits individuals to the US and Canada, and reportedly organizations to the US, Canada, EU and UK. Otherwise, you'd need a certificate from a commercial CA.
- **Windows testing:** Phase 2 needs a real x64 PC or a remote x64 VM, because this Apple Silicon Mac can't load x64 drivers.
- **Older Windows 10:** ovpn-dco needs version 2004 or later. Older versions would use tap-windows6 †.
- **Test server:** do you have a test `.ovpn` profile? If not, I'll set up a local test server, but real leak tests need a remote one.

## 6. Approved defaults

1. **macOS first**, because your brief left the Phase 1 platform open and this is a Mac.
2. **GPLv2 helper**, with the app's license decided by you before release.
3. **The extra `respond` command** for login prompts.
4. **The kill switch behavior** in the table above.
5. **Both Windows drivers**, because ovpn-dco doesn't support older ciphers such as AES-CBC.

**Sources:** [OpenVPN 2.7.10](https://github.com/OpenVPN/openvpn/releases/tag/v2.7.10) · [OpenVPN license](https://github.com/OpenVPN/openvpn/blob/v2.7.10/COPYING) · [Windows service protocol header](https://github.com/OpenVPN/openvpn/blob/v2.7.10/include/openvpn-msg.h) · [ovpn-dco-win](https://github.com/OpenVPN/ovpn-dco-win) · [tap-windows6 license](https://github.com/OpenVPN/tap-windows6/blob/master/COPYING) · [OpenVPN trademark terms](https://openvpn.net/license/) · [Artifact Signing quickstart](https://learn.microsoft.com/azure/artifact-signing/quickstart) · [Artifact Signing regions, Q&A](https://learn.microsoft.com/en-us/answers/questions/5915697/can-an-irish-sole-trader-(non-incorporated)-qualif) · [Apple forum on SMAppService signing](https://developer.apple.com/forums/thread/799910)
