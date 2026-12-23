VpnST test version for Macs with Apple silicon (macOS 13 or later)

This is an early test version. Do not rely on it for privacy: it does not
block DNS or IPv6 leaks yet, and it has no kill switch.

It is not signed by an Apple developer account, so macOS cannot tell you who
made it. Only continue if you downloaded it from
https://github.com/tuotem/VpnST/releases and trust that source.

INSTALL
1. Move VpnST.app to your Applications folder.
2. Open it. macOS says that it cannot check the app. Close the message.
3. Open System Settings > Privacy & Security, scroll down to the message about
   VpnST, and click Open Anyway. On older versions of macOS, you can instead
   Control-click the app and choose Open.
4. Open Terminal, type "bash " (with a space), drag install-helper.sh from this
   folder into the window, and press Return. Enter your Mac password. Nothing
   appears while you type it.
   The helper runs as root. It starts OpenVPN and changes the network settings.
5. Import your .ovpn file in VpnST and click Connect.

UPDATE
Quit VpnST, replace the app, and run install-helper.sh from the new download.
The helper accepts only the exact app version it was installed with.

UNINSTALL
Quit VpnST. Run uninstall-helper.sh in the same way as step 4, then move
VpnST.app to the Trash. Your profiles are in
~/Library/Application Support/com.vpnst.app. Delete that folder to remove them.

LICENSE
VpnST is licensed under the GNU GPL version 2. The source code of VpnST and of
the bundled OpenVPN, OpenSSL, LZ4 and LZO is on the same Releases page. All
licenses are in VpnST.app/Contents/Resources/licenses.
VpnST is not affiliated with OpenVPN Inc.
