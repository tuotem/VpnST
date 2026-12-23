use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::process::Command;

fn run(answer: &'static [u8]) -> (String, bool) {
    let base = std::env::temp_dir().join(format!("vst-hook-{}-{}", std::process::id(), answer.len()));
    std::fs::create_dir_all(base.join("bin")).unwrap();
    std::fs::create_dir_all(base.join("run")).unwrap();
    let exe = base.join("bin/dns-updown");
    std::fs::copy(env!("CARGO_BIN_EXE_dns-updown"), &exe).unwrap();
    let l = UnixListener::bind(base.join("run/dns.sock")).unwrap();
    let t = std::thread::spawn(move || {
        let (mut c, _) = l.accept().unwrap();
        let mut s = String::new();
        c.read_to_string(&mut s).unwrap();
        c.write_all(answer).unwrap();
        s
    });
    let ok = Command::new(&exe)
        .env_clear()
        .env("script_type", "dns-up")
        .env("dns_server_1_address_1", "10.8.0.1")
        .env("dns_search_domain_1", "a\nscript_type=dns-down")
        .env("SECRET", "x")
        .status()
        .unwrap()
        .success();
    let text = t.join().unwrap();
    std::fs::remove_dir_all(&base).unwrap();
    (text, ok)
}

#[test]
fn passes_only_dns_values() {
    let (text, ok) = run(b"ok");
    let mut lines: Vec<_> = text.lines().collect();
    lines.sort();
    assert_eq!(lines, ["dns_server_1_address_1=10.8.0.1", "script_type=dns-up"]);
    assert!(ok);
}

#[test]
fn reports_failure() {
    assert!(!run(b"failed").1);
}
