//! Connects to a real OpenVPN server on this computer. Uses OpenVPN's "null"
//! device, so it needs no root and changes no network settings.
//! Build OpenVPN first: third_party/openvpn/build-macos.sh

use std::fs;
use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};
use vpnst_helper::dns::Store;
use vpnst_helper::engine::{Config, Engine};
use vpnst_helper::paths::Paths;
use vpnst_helper::service::handle;
use vpnst_ipc::*;

const UID: u32 = 501;

struct NoStore;
impl Store for NoStore {
    fn get(&self, _: &str) -> Option<plist::Value> { None }
    fn set(&self, _: &str, _: &plist::Value) -> bool { false }
    fn remove(&self, _: &str) -> bool { false }
}

fn dist() -> PathBuf {
    let d = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../third_party/openvpn/dist");
    assert!(d.join("openvpn").exists(), "run third_party/openvpn/build-macos.sh first");
    d.canonicalize().unwrap()
}

fn ssl(dir: &Path, args: &[&str]) {
    let o = Command::new("/usr/bin/openssl").args(args).current_dir(dir).output().unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
}

/// A throwaway certificate authority with a server and a client certificate.
fn certificates(dir: &Path) {
    fs::write(dir.join("server.ext"), "extendedKeyUsage=serverAuth\nkeyUsage=digitalSignature\n").unwrap();
    fs::write(dir.join("client.ext"), "extendedKeyUsage=clientAuth\nkeyUsage=digitalSignature\n").unwrap();
    for ca in ["ca", "other"] {
        ssl(dir, &["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", &format!("{ca}.key")]);
        ssl(dir, &["req", "-x509", "-sha256", "-new", "-key", &format!("{ca}.key"), "-subj", &format!("/CN={ca}"), "-days", "2", "-out", &format!("{ca}.crt")]);
    }
    for n in ["server", "client"] {
        ssl(dir, &["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", &format!("{n}.ec")]);
        ssl(dir, &["pkcs8", "-topk8", "-nocrypt", "-in", &format!("{n}.ec"), "-out", &format!("{n}.key")]);
        ssl(dir, &["req", "-sha256", "-new", "-key", &format!("{n}.key"), "-subj", &format!("/CN={n}"), "-out", &format!("{n}.csr")]);
        ssl(dir, &["x509", "-req", "-sha256", "-in", &format!("{n}.csr"), "-CA", "ca.crt", "-CAkey", "ca.key", "-set_serial", "7", "-days", "2", "-extfile", &format!("{n}.ext"), "-out", &format!("{n}.crt")]);
    }
    ssl(dir, &["pkcs8", "-topk8", "-v2", "aes256", "-passout", "pass:key-secret", "-in", "client.ec", "-out", "locked.key"]);
}

struct Server(Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Lab {
    dir: tempfile::TempDir,
    port: u16,
    server: Option<Server>,
    engine: Arc<Engine>,
}

impl Lab {
    fn new(login: bool, timeout: u64, lost: u64) -> Self {
        // A short path, because Unix socket paths are limited to 104 bytes.
        let dir = tempfile::Builder::new().prefix("vst").tempdir_in("/tmp").unwrap();
        certificates(dir.path());
        fs::write(dir.path().join("verify.sh"),
            "#!/bin/sh\n[ \"$username\" = alice ] || exit 1\ncase \"$password\" in correct|SCRV1:Y29ycmVjdA==:MTIzNDU2) exit 0;; esac\nexit 1\n").unwrap();
        Command::new("/bin/chmod").args(["+x", "verify.sh"]).current_dir(dir.path()).status().unwrap();
        let port = UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let base = dir.path().canonicalize().unwrap().join("b");
        let mut config = Config::new(Paths { base, source: dist() });
        config.null_tunnel = true;
        config.connect_timeout = Duration::from_secs(timeout);
        config.app_lost = Duration::from_secs(lost);
        let engine = Engine::start(config, Box::new(NoStore)).unwrap();
        let mut lab = Lab { dir, port, server: None, engine };
        lab.start_server(login);
        lab
    }

    fn start_server(&mut self, login: bool) {
        let mut c = Command::new(dist().join("openvpn"));
        c.args(["--dev", "null", "--topology", "subnet", "--server", "10.29.41.0", "255.255.255.0",
            "--ca", "ca.crt", "--cert", "server.crt", "--key", "server.key", "--dh", "none",
            "--local", "127.0.0.1", "--proto", "udp", "--ifconfig-noexec", "--route-noexec",
            "--keepalive", "1", "4", "--push", "dhcp-option DNS 10.29.41.1", "--script-security", "3", "--lport"])
            .arg(self.port.to_string());
        if login {
            c.args(["--auth-user-pass-verify", "./verify.sh", "via-env"]);
        }
        self.server = Some(Server(c.current_dir(self.dir.path()).stdin(Stdio::null()).stdout(Stdio::null()).spawn().unwrap()));
    }

    fn profile(&self, extra: &str, ca: &str, key: &str) -> String {
        let f = |n: &str| fs::read_to_string(self.dir.path().join(n)).unwrap();
        format!("client\ndev tun\nproto udp\nremote 127.0.0.1 {}\nnobind\nremote-cert-tls server\n{extra}\n<ca>\n{}</ca>\n<cert>\n{}</cert>\n<key>\n{}</key>\n",
            self.port, f(ca), f("client.crt"), f(key))
    }

    fn send(&self, uid: u32, request: Request) -> Reply {
        let bytes = serde_json::to_vec(&Envelope { version: PROTOCOL_VERSION, request }).unwrap();
        serde_json::from_slice(&handle(&self.engine, uid, Some(UID), &bytes)).unwrap()
    }
    fn connect(&self, profile: String) {
        let r = self.send(UID, Request::Connect { profile_id: "p1".into(), profile });
        assert!(matches!(r, Reply::Ok), "{r:?}");
    }
    fn status(&self) -> Status {
        match self.send(UID, Request::Status { log_after: 0 }) { Reply::Status(s) => *s, r => panic!("{r:?}") }
    }
    fn answer(&self, id: u64, username: &str, password: &str, code: &str) {
        let answer = Answer { username: username.into(), password: password.into(), code: code.into() };
        let r = self.send(UID, Request::Respond { prompt_id: id, answer });
        assert!(matches!(r, Reply::Ok), "{r:?}");
    }
    fn until(&self, what: &str, f: impl Fn(&Status) -> bool) -> Status {
        let end = Instant::now() + Duration::from_secs(25);
        loop {
            let s = self.status();
            if f(&s) { return s; }
            assert!(s.state != State::Error, "waiting for {what}: {:?}", s.error); // Fail fast.
            assert!(Instant::now() < end, "waiting for {what}: {s:#?}");
            std::thread::sleep(Duration::from_millis(40));
        }
    }
    fn state(&self, state: State) -> Status { self.until(&format!("{state:?}"), |s| s.state == state) }
    fn state_or_error(&self) {
        let end = Instant::now() + Duration::from_secs(10);
        while !matches!(self.status().state, State::Error | State::Disconnected) {
            assert!(Instant::now() < end, "the session did not end");
            std::thread::sleep(Duration::from_millis(40));
        }
    }
    fn prompt(&self) -> Prompt { self.until("a prompt", |s| s.prompt.is_some()).prompt.unwrap() }
    fn assert_clean(&self) {
        let left: Vec<_> = fs::read_dir(self.dir.path().join("b/run")).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert!(left.is_empty(), "{left:?}");
        assert!(!self.dir.path().join("b/state/journal.json").exists());
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        self.engine.shut_down(); // Tests may end while connected.
    }
}

#[test]
fn certificate_login_connects_and_disconnects() {
    let lab = Lab::new(false, 20, 60);
    lab.connect(lab.profile("", "ca.crt", "client.key"));
    let s = lab.state(State::Connected);
    assert_eq!((s.vpn_ip.as_deref(), s.server.as_deref()), (Some("10.29.41.2"), Some("127.0.0.1")));
    assert!(!lab.dir.path().join("b/run/session.ovpn").exists(), "keys must leave the disk");
    lab.until("traffic counters", |s| s.bytes_in > 0 && s.bytes_out > 0);

    // One session at a time, and other users learn nothing about it.
    assert!(matches!(lab.send(UID, Request::Connect { profile_id: "p2".into(), profile: lab.profile("", "ca.crt", "client.key") }),
        Reply::Error { error } if error.code == ErrorCode::Busy));
    assert!(matches!(lab.send(UID + 1, Request::Disconnect), Reply::Error { error } if error.code == ErrorCode::NotAllowed));

    lab.send(UID, Request::Disconnect);
    lab.state(State::Disconnected);
    lab.assert_clean();
}

#[test]
fn wrong_password_asks_again() {
    let lab = Lab::new(true, 20, 60);
    lab.connect(lab.profile("auth-user-pass", "ca.crt", "client.key"));
    let p = lab.prompt();
    assert_eq!((p.kind, p.retry), (PromptKind::Login { challenge: None }, false));
    lab.answer(p.id, "alice", "not-the-password", "");
    let again = lab.until("a second prompt", |s| s.prompt.as_ref().is_some_and(|q| q.id != p.id)).prompt.unwrap();
    assert!(again.retry);
    // An answer to the old prompt is refused.
    assert!(matches!(lab.send(UID, Request::Respond { prompt_id: p.id, answer: Answer::default() }),
        Reply::Error { error } if error.code == ErrorCode::NoPrompt));
    lab.answer(again.id, "alice", "correct", "");
    let s = lab.state(State::Connected);
    let log: String = s.log.iter().map(|l| l.text.as_str()).collect();
    assert!(!log.is_empty() && !log.contains("not-the-password") && !log.contains("alice"));
}

#[test]
fn one_time_code_login() {
    let lab = Lab::new(true, 20, 60);
    lab.connect(lab.profile("auth-user-pass\nstatic-challenge \"Enter code\" 1", "ca.crt", "client.key"));
    let p = lab.prompt();
    assert_eq!(p.kind, PromptKind::Login { challenge: Some(Challenge { text: "Enter code".into(), echo: true }) });
    lab.answer(p.id, "alice", "correct", "123456");
    lab.state(State::Connected);
}

#[test]
fn locked_private_key() {
    let lab = Lab::new(false, 20, 60);
    lab.connect(lab.profile("", "ca.crt", "locked.key"));
    let p = lab.prompt();
    assert_eq!(p.kind, PromptKind::KeyPassphrase);
    lab.answer(p.id, "", "key-secret", "");
    lab.state(State::Connected);
}

#[test]
fn wrong_key_passphrase_is_explained() {
    let lab = Lab::new(false, 20, 60);
    lab.connect(lab.profile("", "ca.crt", "locked.key"));
    let p = lab.prompt();
    lab.answer(p.id, "", "wrong-secret", "");
    let s = lab.until("a retry or an error", |s| s.state == State::Error || s.prompt.as_ref().is_some_and(|q| q.id != p.id));
    assert!(s.error.is_some_and(|e| e.code == ErrorCode::AuthFailed) || s.prompt.is_some_and(|p| p.retry));
}

#[test]
fn untrusted_server_is_refused() {
    let lab = Lab::new(false, 20, 60);
    lab.connect(lab.profile("", "other.crt", "client.key"));
    assert_eq!(lab.state(State::Error).error.unwrap().code, ErrorCode::CertificateInvalid);
    lab.assert_clean();
}

#[test]
fn silent_server_times_out() {
    let mut lab = Lab::new(false, 3, 60);
    lab.server = None;
    let _keep_port_silent = UdpSocket::bind(("127.0.0.1", lab.port)).unwrap();
    lab.connect(lab.profile("", "ca.crt", "client.key"));
    assert_eq!(lab.state(State::Error).error.unwrap().code, ErrorCode::Timeout);
}

#[test]
fn reconnects_after_the_server_restarts() {
    let mut lab = Lab::new(false, 20, 60);
    lab.connect(lab.profile("connect-retry 1", "ca.crt", "client.key"));
    lab.state(State::Connected);
    lab.server = None;
    lab.state(State::Reconnecting);
    lab.start_server(false);
    lab.state(State::Connected);
}

#[test]
fn disconnects_when_the_app_is_gone() {
    let lab = Lab::new(false, 20, 2);
    lab.connect(lab.profile("", "ca.crt", "client.key"));
    lab.state(State::Connected);
    std::thread::sleep(Duration::from_secs(5)); // No status requests, as after an app crash.
    assert_eq!(lab.status().state, State::Disconnected);
    lab.assert_clean();
}

#[test]
fn an_openvpn_crash_is_reported_and_cleaned_up() {
    let lab = Lab::new(false, 20, 60);
    lab.connect(lab.profile("", "ca.crt", "client.key"));
    lab.state(State::Connected);
    let journal = lab.dir.path().join("b/state/journal.json");
    let pid = serde_json::from_slice::<serde_json::Value>(&fs::read(&journal).unwrap()).unwrap()["openvpn_pid"].as_i64().unwrap();
    // OpenVPN crashes: the user sees an error, and nothing is left behind.
    unsafe { libc::kill(pid as i32, libc::SIGKILL) };
    assert_eq!(lab.state(State::Error).error.unwrap().code, ErrorCode::EngineFailed);
    lab.assert_clean();
}

#[test]
fn a_restarted_helper_stops_the_old_openvpn() {
    let lab = Lab::new(false, 20, 60);
    lab.connect(lab.profile("", "ca.crt", "client.key"));
    lab.state(State::Connected);
    let pid = || serde_json::from_slice::<serde_json::Value>(&fs::read(lab.dir.path().join("b/state/journal.json")).ok()?)
        .ok()?["openvpn_pid"].as_i64();
    let old = pid().unwrap() as i32;
    // A second engine on the same folder is what launchd starts after a crash.
    let mut config = Config::new(Paths { base: lab.dir.path().canonicalize().unwrap().join("b"), source: dist() });
    config.null_tunnel = true;
    let _new = Engine::start(config, Box::new(NoStore)).unwrap();
    lab.state_or_error();
    assert_eq!(unsafe { libc::kill(old, 0) }, -1, "the old OpenVPN must be gone");
    lab.assert_clean();
}

#[test]
fn hostile_profiles_never_reach_openvpn() {
    let lab = Lab::new(false, 20, 60);
    for extra in ["up /usr/bin/true", "ca /etc/passwd", "management 127.0.0.1 1"] {
        let r = lab.send(UID, Request::Connect { profile_id: "p".into(), profile: lab.profile(extra, "ca.crt", "client.key") });
        assert!(matches!(r, Reply::Error { error } if error.code == ErrorCode::InvalidProfile), "{extra}");
    }
    let r = lab.send(UID, Request::Connect { profile_id: "../x".into(), profile: String::new() });
    assert!(matches!(r, Reply::Error { error } if error.code == ErrorCode::BadRequest));
    assert_eq!(lab.status().state, State::Disconnected);
}
