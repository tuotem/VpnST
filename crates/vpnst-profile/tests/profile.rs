use std::fs;
use vpnst_profile::{import_file, parse, ImportError, ProfileError};

const CA: &str = "<ca>\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n</ca>\n";
const STATIC_KEY: &str = "-----BEGIN OpenVPN Static key V1-----\n00\n-----END OpenVPN Static key V1-----\n";

fn with(extra: &str) -> String {
    format!("client\ndev tun\nremote vpn.example.com 1194 udp\n{CA}{extra}\n")
}

#[test]
fn accepts_a_typical_profile() {
    let p = parse(&with("nobind\ncipher AES-256-GCM\nremote-cert-tls server\nauth-user-pass\nverb 3")).unwrap();
    assert_eq!(p.profile.servers(), ["vpn.example.com"]);
    assert!(p.profile.needs_password());
    assert_eq!(p.notices.len(), 1);
    assert_eq!(p.notices[0].directive, "verb");
}

#[test]
fn rejects_dangerous_directives() {
    for d in [
        "up /tmp/x", "down /tmp/x", "route-up /tmp/x", "route-pre-down /tmp/x", "ipchange /tmp/x",
        "tls-verify /tmp/x", "plugin /tmp/x.so", "engine dynamic", "providers /tmp/x",
        "script-security 2", "log /etc/x", "log-append /etc/x", "status /etc/x", "writepid /etc/x",
        "management 127.0.0.1 1", "management-client", "config /etc/passwd", "cd /tmp", "chroot /tmp",
        "dns-updown /tmp/x", "tmp-dir /tmp", "tls-export-cert /tmp", "replay-persist /etc/x",
        "iproute /tmp/x", "secret /tmp/k", "client-connect /tmp/x", "capath /tmp",
        "--up /tmp/x", "\"up\" /tmp/x", "setenv opt up /tmp/x", "  up\t/tmp/x",
    ] {
        let e = parse(&with(d)).unwrap_err();
        assert!(matches!(e, ProfileError::Forbidden { .. }), "{d}: {e:?}");
    }
}

#[test]
fn rejects_unknown_directives() {
    assert!(matches!(parse(&with("brand-new-option 1")), Err(ProfileError::Unknown { .. })));
    assert!(matches!(parse(&with("UP /tmp/x")), Err(ProfileError::Unknown { .. })));
    // The profile can mark unknown names as optional, but not dangerous ones.
    assert!(parse(&with("ignore-unknown-option brand-new-option\nbrand-new-option 1")).is_ok());
    assert!(parse(&with("ignore-unknown-option up\nup /tmp/x")).is_err());
}

#[test]
fn rejects_bad_values() {
    for d in [
        "remote -x 1", "remote a b", "remote h 0", "remote h 70000", "cipher \"a b\"", "dev tap",
        "dhcp-option DNS nope", "dhcp-option DOMAIN \"a b\"", "route 10.0.0.0 x", "proto sctp",
        "remote-cert-tls client", "http-proxy h 80 /etc/passwd basic", "tls-cipher \"a\\\"b\"",
        "dns server 0 address nope", "tun-mtu -1",
    ] {
        assert!(parse(&with(d)).is_err(), "{d}");
    }
}

#[test]
fn embedded_data_cannot_escape_its_block() {
    let evil = "<cert>\n-----BEGIN CERTIFICATE-----\n </cert> x\nup /tmp/x\n</cert>";
    assert!(parse(&with(evil)).is_err());
    let nested = "<cert>\n-----BEGIN CERTIFICATE-----\n<up>\n</cert>";
    assert!(parse(&with(nested)).is_err());
    assert!(parse(&with("<up>\nx\n</up>")).is_err());
    assert!(parse(&with("<ca>\n-----BEGIN ")).is_err());
}

#[test]
fn connection_blocks_follow_the_allowlist() {
    let ok = parse(&with("<connection>\nremote b.example.com 443 tcp\n</connection>")).unwrap();
    assert_eq!(ok.profile.servers(), ["vpn.example.com", "b.example.com"]);
    assert!(parse(&with("<connection>\nremote b 1\nup /tmp/x\n</connection>")).is_err());
    assert!(parse(&with("<connection>\nredirect-gateway\n</connection>")).is_err());
}

#[test]
fn rendering_is_stable_and_escaped() {
    let p = parse(&with("verify-x509-name \"C=US, CN=a \\\"b\\\" \\\\c\" subject")).unwrap().profile;
    let out = p.render();
    assert!(out.contains(r#"verify-x509-name "C=US, CN=a \"b\" \\c" "subject""#), "{out}");
    assert_eq!(parse(&out).unwrap().profile, p);
}

#[test]
fn passwords_in_a_profile_are_not_kept() {
    let p = parse(&with("<auth-user-pass>\nbob\nhunter2\n</auth-user-pass>")).unwrap();
    assert!(p.profile.needs_password());
    assert!(!p.profile.render().contains("hunter2"));
}

#[test]
fn warns_when_the_server_is_not_checked() {
    let weak = parse(&with("")).unwrap();
    assert!(weak.notices.iter().any(|n| n.directive == "remote-cert-tls"));
    assert!(parse(&with("remote-cert-tls server")).unwrap().notices.is_empty());
}

#[test]
fn comments_line_endings_and_bom() {
    let text = format!("\u{feff}{}", with("# note\n; note\ncipher AES-256-GCM # x\n")).replace('\n', "\r\n");
    assert!(parse(&text).is_ok());
}

#[test]
fn missing_parts_are_named() {
    assert_eq!(parse("client\ndev tun\n").unwrap_err(), ProfileError::Missing("remote"));
    assert_eq!(parse("client\ndev tun\nremote h\n").unwrap_err(), ProfileError::Missing("ca"));
}

#[test]
fn helper_never_reads_files() {
    let e = parse("client\ndev tun\nremote h\nca /etc/passwd\n").unwrap_err();
    assert!(matches!(e, ProfileError::ExternalFile { .. }));
}

#[test]
fn import_embeds_nearby_files() {
    let d = tempfile::tempdir().unwrap();
    fs::write(d.path().join("ca.crt"), "-----BEGIN CERTIFICATE-----\nCAFE\n-----END CERTIFICATE-----\n").unwrap();
    fs::write(d.path().join("ta.key"), STATIC_KEY).unwrap();
    fs::write(d.path().join("id.p12"), [0u8, 159, 146, 150]).unwrap();
    let f = d.path().join("a.ovpn");
    fs::write(&f, "client\ndev tun\nremote h\nca ca.crt\ntls-auth ta.key 1\npkcs12 id.p12\nauth-user-pass login.txt\n").unwrap();
    let i = import_file(&f, &[]).unwrap();
    let out = i.profile.render();
    assert!(out.contains("CAFE") && out.contains("key-direction \"1\"") && out.contains("AJ+Slg=="));
    assert!(i.notices.iter().any(|n| n.directive == "auth-user-pass"));
    // The stored result must satisfy the helper's stricter parser.
    assert_eq!(parse(&out).unwrap().profile, i.profile);
}

#[test]
fn import_asks_before_leaving_the_folder() {
    let d = tempfile::tempdir().unwrap();
    let sub = d.path().join("sub");
    fs::create_dir(&sub).unwrap();
    let ca = d.path().join("ca.crt");
    fs::write(&ca, "-----BEGIN CERTIFICATE-----\nCAFE\n").unwrap();
    std::os::unix::fs::symlink(&ca, sub.join("link.crt")).unwrap();
    for name in ["../ca.crt", "link.crt", ca.to_str().unwrap()] {
        let f = sub.join("a.ovpn");
        fs::write(&f, format!("client\ndev tun\nremote h\nca {name}\n")).unwrap();
        let Err(ImportError::OutsideFolder(paths)) = import_file(&f, &[]) else { panic!("{name}") };
        assert!(import_file(&f, &paths).unwrap().profile.render().contains("CAFE"));
    }
}

#[test]
fn import_reports_missing_and_special_files() {
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("a.ovpn");
    fs::write(&f, "client\ndev tun\nremote h\nca gone.crt\n").unwrap();
    assert!(import_file(&f, &[]).unwrap_err().to_string().contains("not found"));
    assert!(import_file(d.path(), &[]).is_err());
}

#[test]
fn random_input_never_panics() {
    // Small deterministic mutation test. A real fuzz target comes with CI.
    let base = with("<connection>\nremote b 1\n</connection>\nverify-x509-name 'a b' name");
    let mut seed = 0x9e37_79b9u32;
    for _ in 0..20_000 {
        let mut b = base.clone().into_bytes();
        for _ in 0..4 {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            let i = seed as usize % b.len();
            b[i] = b"<>/\"'\\ \n#;-\0ua"[(seed >> 8) as usize % 14];
        }
        if let Ok(p) = parse(&String::from_utf8_lossy(&b)) {
            let again = parse(&p.profile.render()).expect("rendered output must parse");
            assert_eq!(again.profile, p.profile);
        }
    }
}
