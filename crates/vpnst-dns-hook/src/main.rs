//! OpenVPN runs this program when DNS settings change. It only passes the DNS
//! values to the helper, which checks and applies them. No shell is involved.

use std::io::{Read, Write};
use std::os::unix::{ffi::OsStrExt, net::UnixStream};
use std::time::Duration;

fn run() -> std::io::Result<bool> {
    // Installed as <base>/bin/dns-updown; the helper listens in <base>/run.
    let exe = std::env::current_exe()?;
    let base = exe.parent().and_then(|p| p.parent()).ok_or(std::io::ErrorKind::NotFound)?;
    let mut helper = UnixStream::connect(base.join("run/dns.sock"))?;
    helper.set_read_timeout(Some(Duration::from_secs(10)))?;
    helper.set_write_timeout(Some(Duration::from_secs(5)))?;

    let mut message = Vec::new();
    for (key, value) in std::env::vars_os() {
        let (k, v) = (key.as_bytes(), value.as_bytes());
        let wanted = k.starts_with(b"dns_") || k == b"script_type";
        if wanted && !v.contains(&b'\n') && !k.contains(&b'\n') {
            message.extend_from_slice(k);
            message.push(b'=');
            message.extend_from_slice(v);
            message.push(b'\n');
        }
    }
    helper.write_all(&message)?;
    helper.shutdown(std::net::Shutdown::Write)?;
    let mut answer = String::new();
    helper.take(16).read_to_string(&mut answer)?;
    Ok(answer.trim() == "ok")
}

fn main() {
    let ok = run().unwrap_or_else(|e| {
        eprintln!("dns-updown: {e}");
        false
    });
    std::process::exit(if ok { 0 } else { 1 });
}
