fn main() {
    let dev = std::env::var_os("CARGO_FEATURE_DEV").is_some();
    let release = std::env::var("PROFILE").as_deref() == Ok("release");
    for name in ["VPNST_OPENVPN_SHA256", "VPNST_DNS_HOOK_SHA256", "VPNST_TEAM_ID"] {
        println!("cargo:rerun-if-env-changed={name}");
        if release && !dev && std::env::var_os(name).is_none() {
            panic!("{name} must be set for a release helper. Use scripts/build-macos.sh.");
        }
    }
}
