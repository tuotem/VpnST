//! Runs one OpenVPN session at a time and reports its progress.

use crate::dns::{parse_hook, DnsManager, HookMessage, Store};
use crate::journal::Journal;
use crate::note;
use crate::paths::{write_new, Paths};
use std::collections::VecDeque;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::IpAddr;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use vpnst_ipc::{
    Answer, Challenge, ErrorCode, Failure, LogLine, Prompt, PromptKind, State, Status, APP_LOST_SECS,
};
use vpnst_mgmt::{self as mgmt, DynamicChallenge, Event, StaticChallenge};
use vpnst_profile::Profile;
use vpnst_redact::Redactor;
use zeroize::Zeroizing;

const LOG_LINES: usize = 1000;

pub struct Config {
    pub paths: Paths,
    /// Tests only: no network device, routes or DNS changes, so no root.
    pub null_tunnel: bool,
    /// Give up if the first connection takes longer than this.
    pub connect_timeout: Duration,
    pub app_lost: Duration,
}

impl Config {
    pub fn new(paths: Paths) -> Self {
        Self {
            paths,
            null_tunnel: false,
            connect_timeout: Duration::from_secs(90),
            app_lost: Duration::from_secs(APP_LOST_SECS),
        }
    }
}

enum Msg {
    Management(String),
    ManagementClosed,
    Log(String),
    Answer(Answer),
    DnsFailed(String),
    Disconnect,
}

struct Shared {
    status: Status,
    connected_at: Option<Instant>,
    last_seen: Instant,
    owner: Option<u32>,
    session: Option<Sender<Msg>>,
    next_prompt: u64,
    log: VecDeque<LogLine>,
    next_seq: u64,
    redactor: Redactor,
}

pub struct Engine {
    config: Config,
    journal: Arc<Journal>,
    dns: Arc<DnsManager>,
    shared: Mutex<Shared>,
}

impl Engine {
    /// Undoes whatever a previous run left behind, then gets ready.
    pub fn start(config: Config, store: Box<dyn Store>) -> io::Result<Arc<Self>> {
        config.paths.prepare()?;
        let journal = Arc::new(Journal::open(config.paths.journal()));
        let dns = Arc::new(DnsManager::new(store, journal.clone()));
        let status = Status { helper_version: env!("CARGO_PKG_VERSION").into(), ..Status::default() };
        let engine = Arc::new(Self {
            config,
            journal,
            dns,
            shared: Mutex::new(Shared {
                status,
                connected_at: None,
                last_seen: Instant::now(),
                owner: None,
                session: None,
                next_prompt: 1,
                log: VecDeque::new(),
                next_seq: 1,
                redactor: Redactor::default(),
            }),
        });
        engine.recover();
        Ok(engine)
    }

    fn lock(&self) -> MutexGuard<'_, Shared> {
        self.shared.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The user who started the current session.
    pub fn owner(&self) -> Option<u32> {
        self.lock().owner
    }

    pub fn connect(self: &Arc<Self>, uid: u32, profile_id: String, profile: Profile) -> Result<(), Failure> {
        let (tx, rx) = channel();
        {
            let mut s = self.lock();
            if s.session.is_some() {
                return Err(Failure::new(ErrorCode::Busy, "A VPN connection is already active"));
            }
            s.session = Some(tx.clone());
            s.owner = Some(uid);
            s.last_seen = Instant::now();
            s.connected_at = None;
            s.redactor = Redactor::default();
            s.log.clear();
            s.status = Status {
                helper_version: std::mem::take(&mut s.status.helper_version),
                state: State::Connecting,
                profile_id: Some(profile_id),
                ..Status::default()
            };
        }
        let engine = self.clone();
        thread::spawn(move || {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                Session::run(&engine, &profile, tx, rx)
            }))
            .unwrap_or_else(|_| Err(Failure::new(ErrorCode::Internal, "The helper had an internal error")));
            engine.clean_up();
            engine.finish(result.err());
        });
        Ok(())
    }

    pub fn disconnect(&self) {
        let mut s = self.lock();
        match &s.session {
            Some(tx) => {
                let _ = tx.send(Msg::Disconnect);
            }
            // Nothing runs: this clears an old error message.
            None => {
                s.status.state = State::Disconnected;
                s.status.error = None;
            }
        }
    }

    /// Ends the session and waits until the network is restored.
    pub fn shut_down(&self) {
        self.disconnect();
        let end = Instant::now() + Duration::from_secs(15);
        while self.lock().session.is_some() && Instant::now() < end {
            thread::sleep(Duration::from_millis(50));
        }
        self.recover();
    }

    pub fn answer(&self, prompt_id: u64, answer: Answer) -> Result<(), Failure> {
        let mut s = self.lock();
        if s.status.prompt.as_ref().map(|p| p.id) != Some(prompt_id) {
            return Err(Failure::new(ErrorCode::NoPrompt, "This login request is no longer active"));
        }
        for v in [&answer.username, &answer.password, &answer.code] {
            if v.len() > mgmt::MAX_VALUE || v.chars().any(char::is_control) {
                return Err(Failure::new(ErrorCode::InvalidAnswer, mgmt::BadValue.to_string()));
            }
        }
        s.redactor.add(&answer.password);
        s.redactor.add(&answer.code);
        s.status.prompt = None;
        if let Some(tx) = &s.session {
            let _ = tx.send(Msg::Answer(answer));
        }
        Ok(())
    }

    pub fn status(&self, log_after: u64) -> Status {
        let mut s = self.lock();
        s.last_seen = Instant::now();
        Status {
            connected_secs: s.connected_at.map(|t| t.elapsed().as_secs()),
            log_next: s.next_seq,
            log: s.log.iter().filter(|l| l.seq > log_after).cloned().collect(),
            ..s.status.clone()
        }
    }

    fn log(&self, line: &str) {
        let mut s = self.lock();
        let entry = LogLine {
            seq: s.next_seq,
            unix_time: SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs()),
            text: s.redactor.clean(line),
        };
        s.next_seq += 1;
        s.log.push_back(entry);
        if s.log.len() > LOG_LINES {
            s.log.pop_front();
        }
    }

    fn ask(&self, kind: PromptKind, retry: bool) {
        let mut s = self.lock();
        let id = s.next_prompt;
        s.next_prompt += 1;
        s.status.prompt = Some(Prompt { id, kind, retry });
    }

    fn finish(&self, error: Option<Failure>) {
        let mut s = self.lock();
        s.session = None;
        s.owner = None;
        s.connected_at = None;
        s.redactor = Redactor::default();
        s.status = Status {
            helper_version: std::mem::take(&mut s.status.helper_version),
            state: if error.is_some() { State::Error } else { State::Disconnected },
            profile_id: s.status.profile_id.take(),
            error,
            ..Status::default()
        };
    }

    /// The OpenVPN file that this helper runs.
    fn program(&self) -> std::path::PathBuf {
        let paths = &self.config.paths;
        if self.config.null_tunnel { paths.source.join("openvpn") } else { paths.openvpn() }
    }

    fn recover(&self) {
        if let Some(pid) = self.journal.get().openvpn_pid {
            // Only stop the process if it really is our copy of OpenVPN.
            if process_path(pid).as_deref() == self.program().canonicalize().ok().as_deref() {
                note("stopping an OpenVPN process from an earlier run");
                // SAFETY: plain system call on a verified process.
                unsafe { libc::kill(pid, libc::SIGKILL) };
                thread::sleep(Duration::from_millis(200));
            }
        }
        self.clean_up();
    }

    /// Runs after OpenVPN has ended. Safe to call more than once.
    fn clean_up(&self) {
        let run = self.config.paths.run();
        for f in ["session.ovpn", "session.new", "management.sock", "dns.sock"] {
            let _ = fs::remove_file(run.join(f));
        }
        if let Err(e) = self.dns.restore() {
            note(format!("could not restore DNS: {e}"));
        }
        if !self.config.null_tunnel {
            // The tunnel's own routes vanish with its device. Only the route
            // to the VPN server can stay behind, if OpenVPN was killed.
            for ip in self.journal.get().server_routes {
                let family = if ip.is_ipv4() { "-inet" } else { "-inet6" };
                let _ = route(&["-n", "delete", family, "-host", &ip.to_string()]);
            }
        }
        if let Err(e) = self.journal.update(|j| {
            j.openvpn_pid = None;
            j.server_routes.clear();
        }) {
            note(format!("could not update the journal: {e}"));
        }
    }
}

fn route(args: &[&str]) -> io::Result<String> {
    let out = Command::new("/sbin/route").args(args).env_clear().stdin(Stdio::null()).output()?;
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// True if a route for exactly this address already exists.
fn has_host_route(ip: IpAddr) -> bool {
    let family = if ip.is_ipv4() { "-inet" } else { "-inet6" };
    route(&["-n", "get", family, &ip.to_string()]).is_ok_and(|o| {
        o.lines().any(|l| l.trim() == format!("destination: {ip}")) && o.contains("STATIC")
    })
}

#[cfg(target_os = "macos")]
fn process_path(pid: i32) -> Option<std::path::PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: the buffer is valid for the given length.
    let n = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
    (n > 0).then(|| std::ffi::OsStr::from_bytes(&buf[..n as usize]).into())
}

/// Finds a likely cause in OpenVPN's log text.
fn classify(line: &str) -> Option<ErrorCode> {
    let has = |words: &[&str]| words.iter().any(|w| line.contains(w));
    if has(&["VERIFY ERROR", "certificate verify failed", "VERIFY KU ERROR", "VERIFY EKU ERROR", "VERIFY X509NAME ERROR"]) {
        Some(ErrorCode::CertificateInvalid)
    } else if has(&["Cannot resolve host address"]) {
        Some(ErrorCode::ServerNotFound)
    } else if has(&["AUTH_FAILED"]) {
        Some(ErrorCode::AuthFailed)
    } else if has(&["Connection refused", "No route to host", "Network is unreachable", "TLS key negotiation failed to occur", "Operation timed out"]) {
        Some(ErrorCode::ServerUnreachable)
    } else if has(&["tls-crypt unwrap error", "TLS Error", "TLS_ERROR", "HMAC authentication failed"]) {
        Some(ErrorCode::TlsFailed)
    } else if has(&["Options error"]) {
        Some(ErrorCode::EngineFailed)
    } else {
        None
    }
}

enum Login {
    Account { realm: String, challenge: Option<StaticChallenge> },
    Code { realm: String, challenge: DynamicChallenge },
    Key { realm: String },
}

struct Session<'a> {
    engine: &'a Arc<Engine>,
    needs_password: bool,
    management: UnixStream,
    login: Option<Login>,
    code_request: Option<DynamicChallenge>,
    refused: bool,
    hold_until: Option<Instant>,
    was_connected: bool,
    /// Time spent connecting, without the time the user spent typing.
    deadline: Instant,
    issue: Option<(ErrorCode, String)>,
    bytes: Option<(Instant, u64, u64)>,
}

impl<'a> Session<'a> {
    fn run(engine: &'a Arc<Engine>, profile: &Profile, tx: Sender<Msg>, rx: Receiver<Msg>) -> Result<(), Failure> {
        let internal = |what: &str, e: io::Error| Failure::new(ErrorCode::EngineFailed, format!("{what}: {e}"));
        let paths = &engine.config.paths;
        paths.prepare().map_err(|e| internal("Could not prepare the helper's folders", e))?;
        if !engine.config.null_tunnel {
            paths.install_programs().map_err(|e| internal("Could not verify OpenVPN", e))?;
        }
        let run = paths.run();
        let (socket, config) = (run.join("management.sock"), run.join("session.ovpn"));
        for f in [&socket, &run.join("dns.sock")] {
            let _ = fs::remove_file(f);
        }
        let hook = UnixListener::bind(run.join("dns.sock")).map_err(|e| internal("Could not start DNS control", e))?;
        listen_for_dns(hook, engine.dns.clone(), tx.clone());

        let text = Zeroizing::new(session_config(profile, &socket.to_string_lossy(), engine.config.null_tunnel));
        write_new(&config, text.as_bytes(), 0o600).map_err(|e| internal("Could not write the session file", e))?;

        let secret = random_secret().map_err(|e| internal("Could not create a session password", e))?;
        let mut child = OpenVpn::spawn(engine, &config, &secret, &tx).map_err(|e| internal("Could not start OpenVPN", e))?;
        let Some(management) = open_management(&socket, &secret, &mut child.0) else {
            child.stop(None);
            // Give the log reader a moment to pass on the last lines.
            let detail = last_error(&rx).unwrap_or_else(|| "OpenVPN did not start".into());
            return Err(Failure::new(ErrorCode::EngineFailed, detail));
        };
        // OpenVPN has read its settings, so the keys can leave the disk now.
        let _ = fs::remove_file(&config);

        let reader = management.try_clone().map_err(|e| internal("Could not read from OpenVPN", e))?;
        thread::spawn(move || {
            for line in BufReader::new(reader).lines() {
                match line {
                    Ok(l) => {
                        if tx.send(Msg::Management(l)).is_err() {
                            return;
                        }
                    }
                    Err(_) => break,
                }
            }
            let _ = tx.send(Msg::ManagementClosed);
        });

        let mut session = Session {
            engine,
            needs_password: profile.needs_password(),
            management,
            login: None,
            code_request: None,
            refused: false,
            hold_until: None,
            was_connected: false,
            deadline: Instant::now() + engine.config.connect_timeout,
            issue: None,
            bytes: None,
        };
        let result = session
            .send("state on\nbytecount 1\nhold release\n")
            .and_then(|()| session.work(&rx));
        engine.lock().status.prompt = None;
        engine.lock().status.state = State::Disconnecting;
        child.stop(Some(&mut session.management));
        result
    }

    fn send(&mut self, text: &str) -> Result<(), Failure> {
        self.management
            .write_all(text.as_bytes())
            .map_err(|_| Failure::new(ErrorCode::EngineFailed, "OpenVPN stopped responding"))
    }

    fn work(&mut self, rx: &Receiver<Msg>) -> Result<(), Failure> {
        let mut last_refresh = Instant::now();
        loop {
            match rx.recv_timeout(Duration::from_millis(250)) {
                Ok(Msg::Disconnect) => return Ok(()),
                Ok(Msg::Management(line)) => self.event(mgmt::parse(&line))?,
                Ok(Msg::Log(line)) => self.log_line(&line)?,
                Ok(Msg::Answer(a)) => self.reply(&a)?,
                Ok(Msg::DnsFailed(e)) => return Err(Failure::new(ErrorCode::DnsFailed, e)),
                Ok(Msg::ManagementClosed) => {
                    // Read what OpenVPN logged on its way out.
                    while let Ok(m) = rx.recv_timeout(Duration::from_millis(300)) {
                        match m {
                            Msg::Log(l) => self.log_line(&l)?,
                            Msg::Disconnect => return Ok(()),
                            _ => {}
                        }
                    }
                    return Err(self.failure(ErrorCode::EngineFailed, "OpenVPN stopped unexpectedly"));
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(Failure::new(ErrorCode::Internal, "The session ended unexpectedly"))
                }
            }

            let now = Instant::now();
            if self.hold_until.is_some_and(|t| now >= t) {
                self.hold_until = None;
                self.send("hold release\n")?;
            }
            if self.login.is_some() {
                self.deadline = now + self.engine.config.connect_timeout;
            }
            if !self.was_connected && now > self.deadline {
                return Err(self.failure(ErrorCode::Timeout, "The server did not answer in time"));
            }
            if self.engine.lock().last_seen.elapsed() > self.engine.config.app_lost {
                note("the app is gone; disconnecting");
                return Ok(());
            }
            if now.duration_since(last_refresh) > Duration::from_secs(2) {
                last_refresh = now;
                if let Err(e) = self.engine.dns.refresh() {
                    return Err(Failure::new(ErrorCode::DnsFailed, e.to_string()));
                }
            }
        }
    }

    /// Prefers the cause found in the log over a general message.
    fn failure(&self, code: ErrorCode, detail: &str) -> Failure {
        match &self.issue {
            Some((c, d)) => Failure::new(*c, d.clone()),
            None => Failure::new(code, detail),
        }
    }

    fn log_line(&mut self, line: &str) -> Result<(), Failure> {
        if let Some(ip) = line.split_once("link remote: [AF_INET").and_then(|(_, r)| link_address(r)) {
            self.remember_server(ip)?;
        }
        if let Some((_, code)) = line.split_once("dns up command exited with status ") {
            if code.trim() != "0" && !self.engine.config.null_tunnel {
                return Err(Failure::new(ErrorCode::DnsFailed, "The VPN's DNS settings could not be applied"));
            }
        }
        if let Some(code) = classify(line) {
            // A general TLS message must not hide a more exact cause.
            if code != ErrorCode::TlsFailed || self.issue.is_none() {
                let text = self.engine.lock().redactor.clean(line);
                self.issue = Some((code, text.clone()));
                if code == ErrorCode::CertificateInvalid && !self.was_connected {
                    return Err(Failure::new(code, text)); // Trying again cannot help.
                }
            }
        }
        Ok(())
    }

    /// Notes the server address before OpenVPN adds a direct route to it.
    fn remember_server(&self, ip: IpAddr) -> Result<(), Failure> {
        let journal = &self.engine.journal;
        if self.engine.config.null_tunnel || journal.get().server_routes.contains(&ip) || has_host_route(ip) {
            return Ok(());
        }
        journal
            .update(|j| j.server_routes.push(ip))
            .map_err(|e| Failure::new(ErrorCode::Internal, format!("Could not save the recovery file: {e}")))
    }

    fn event(&mut self, event: Event) -> Result<(), Failure> {
        match event {
            Event::State(s) => self.state(s),
            Event::ByteCount { rx, tx } => {
                let now = Instant::now();
                let mut g = self.engine.lock();
                let st = &mut g.status;
                if let Some((t, r, x)) = self.bytes {
                    let ms = now.duration_since(t).as_millis().max(1) as u64;
                    st.rate_in = rx.saturating_sub(r).saturating_mul(1000) / ms;
                    st.rate_out = tx.saturating_sub(x).saturating_mul(1000) / ms;
                }
                (st.bytes_in, st.bytes_out) = (rx, tx);
                self.bytes = Some((now, rx, tx));
            }
            Event::Hold { wait_secs } => {
                self.hold_until = Some(Instant::now() + Duration::from_secs(wait_secs.min(30)));
            }
            Event::NeedLogin { realm, challenge } if realm == "Auth" => {
                if let Some(c) = self.code_request.take() {
                    let shown = Challenge { text: c.text.clone(), echo: c.echo };
                    self.login = Some(Login::Code { realm, challenge: c });
                    self.engine.ask(PromptKind::Code { challenge: shown }, false);
                } else {
                    let shown = challenge.as_ref().map(|c| Challenge { text: c.text.clone(), echo: c.echo });
                    self.login = Some(Login::Account { realm, challenge });
                    self.engine.ask(PromptKind::Login { challenge: shown }, std::mem::take(&mut self.refused));
                }
            }
            Event::NeedPassword { realm } if realm == "Private Key" => {
                self.login = Some(Login::Key { realm });
                self.engine.ask(PromptKind::KeyPassphrase, std::mem::take(&mut self.refused));
            }
            Event::NeedLogin { realm, .. } | Event::NeedPassword { realm } => {
                return Err(Failure::new(ErrorCode::UnsupportedLogin, format!("The \"{realm}\" login is not supported")));
            }
            Event::AuthFailed { realm, challenge } => {
                self.refused = challenge.is_none();
                self.code_request = challenge;
                if realm == "Auth" && !self.needs_password {
                    // There is nothing to type again: the certificate was refused.
                    return Err(Failure::new(ErrorCode::AuthFailed, "The server refused this profile's certificate"));
                }
                if realm == "Private Key" {
                    self.issue = Some((ErrorCode::AuthFailed, "The private key passphrase is wrong".into()));
                }
            }
            Event::Info(text) if text.contains("OPEN_URL") || text.contains("WEB_AUTH") => {
                return Err(Failure::new(ErrorCode::UnsupportedLogin, "This server needs a web browser login, which VpnST does not support"));
            }
            Event::Fatal(text) => {
                let text = self.engine.lock().redactor.clean(&text);
                return Err(self.failure(ErrorCode::EngineFailed, &text));
            }
            Event::Info(_) | Event::Other => {}
        }
        Ok(())
    }

    fn state(&mut self, s: mgmt::StateEvent) {
        let mut g = self.engine.lock();
        match s.name.as_str() {
            "CONNECTED" => {
                self.was_connected = true;
                self.issue = None;
                self.refused = false;
                g.connected_at = Some(Instant::now());
                g.status.state = State::Connected;
                g.status.vpn_ip = s.ip;
                g.status.vpn_ip6 = s.ip6;
                g.status.server = s.server;
                g.status.warning = (s.detail != "SUCCESS").then_some(ErrorCode::RouteFailed);
            }
            "EXITING" | "" => {}
            _ => {
                g.connected_at = None;
                g.status.state = if self.was_connected { State::Reconnecting } else { State::Connecting };
                (g.status.rate_in, g.status.rate_out) = (0, 0);
            }
        }
    }

    fn reply(&mut self, a: &Answer) -> Result<(), Failure> {
        let lines = match self.login.take() {
            Some(Login::Account { realm, challenge }) => mgmt::username(&realm, &a.username).and_then(|u| {
                Ok([u, mgmt::login_password(&realm, &a.password, challenge.as_ref(), &a.code)?])
            }),
            Some(Login::Code { realm, challenge }) => mgmt::username(&realm, &challenge.username)
                .and_then(|u| Ok([u, mgmt::dynamic_password(&realm, &challenge, &a.code)?])),
            Some(Login::Key { realm }) => {
                mgmt::passphrase(&realm, &a.password).map(|p| [Zeroizing::new(String::new()), p])
            }
            None => return Ok(()),
        };
        let lines = lines.map_err(|e| Failure::new(ErrorCode::InvalidAnswer, e.to_string()))?;
        self.deadline = Instant::now() + self.engine.config.connect_timeout;
        lines.iter().try_for_each(|l| self.send(l))
    }
}

/// Reads "]1.2.3.4:1194" or "6]2001:db8::1:1194" from a "link remote" line.
fn link_address(s: &str) -> Option<IpAddr> {
    let (_, rest) = s.split_once(']')?;
    let word = rest.split_whitespace().next()?;
    word.rsplit_once(':')?.0.parse().ok()
}

fn last_error(rx: &Receiver<Msg>) -> Option<String> {
    let mut found = None;
    while let Ok(m) = rx.recv_timeout(Duration::from_millis(200)) {
        if let Msg::Log(l) = m {
            if found.is_none() || l.contains("rror") {
                found = Some(l);
            }
        }
    }
    found
}

fn session_config(profile: &Profile, socket: &str, null_tunnel: bool) -> String {
    let mut c = profile.render();
    c.push_str("script-security 1\n"); // Only OpenVPN's own route and DNS commands.
    c.push_str(&format!("management \"{socket}\" unix /dev/stdin\n"));
    c.push_str("management-hold\nmanagement-query-passwords\nauth-retry interact\n");
    c.push_str("verb 3\nsuppress-timestamps\n");
    if null_tunnel {
        c.push_str("dev null\nifconfig-noexec\nroute-noexec\n");
    } else {
        c.push_str("management-client-user root\n");
    }
    c
}

fn random_secret() -> io::Result<Zeroizing<String>> {
    use base64::Engine;
    let mut b = Zeroizing::new([0u8; 32]);
    fs::File::open("/dev/urandom")?.read_exact(&mut *b)?;
    Ok(Zeroizing::new(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(*b)))
}

fn open_management(path: &std::path::Path, secret: &str, child: &mut Child) -> Option<UnixStream> {
    let end = Instant::now() + Duration::from_secs(10);
    let mut s = loop {
        if let Ok(s) = UnixStream::connect(path) {
            break s;
        }
        if Instant::now() > end || !matches!(child.try_wait(), Ok(None)) {
            return None;
        }
        thread::sleep(Duration::from_millis(30));
    };
    s.set_write_timeout(Some(Duration::from_secs(5))).ok()?;
    s.write_all(Zeroizing::new(format!("{secret}\n")).as_bytes()).ok()?;
    Some(s)
}

/// Applies DNS changes in their own thread, so that they also work while the
/// session is shutting down. Ends when the socket file is gone.
fn listen_for_dns(listener: UnixListener, dns: Arc<DnsManager>, tx: Sender<Msg>) {
    let _ = listener.set_nonblocking(true);
    let path = listener.local_addr().ok().and_then(|a| a.as_pathname().map(|p| p.to_path_buf()));
    thread::spawn(move || loop {
        match listener.accept() {
            Ok((mut c, _)) => {
                let _ = c.set_nonblocking(false);
                let _ = c.set_read_timeout(Some(Duration::from_secs(3)));
                let mut text = String::new();
                let result = match (&c).take(64 * 1024).read_to_string(&mut text) {
                    Err(e) => Err(e.to_string()),
                    Ok(_) => match parse_hook(&text) {
                        Ok(HookMessage::Up(config)) => dns.apply(config).map_err(|e| e.to_string()),
                        Ok(HookMessage::Down) => dns.restore().map_err(|e| e.to_string()),
                        Err(e) => Err(e.into()),
                    },
                };
                let _ = c.write_all(if result.is_ok() { b"ok" } else { b"failed" });
                if let Err(e) = result {
                    let _ = tx.send(Msg::DnsFailed(e));
                }
            }
            Err(_) => {
                if !path.as_ref().is_some_and(|p| p.exists()) {
                    return;
                }
                thread::sleep(Duration::from_millis(30));
            }
        }
    });
}

struct OpenVpn(Child);

impl OpenVpn {
    fn spawn(engine: &Arc<Engine>, config: &std::path::Path, secret: &str, tx: &Sender<Msg>) -> io::Result<Self> {
        let paths = &engine.config.paths;
        let (out, out_writer) = io::pipe()?;
        let mut cmd = Command::new(engine.program());
        cmd.arg("--config")
            .arg(config)
            .current_dir(paths.run())
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .stdin(Stdio::piped())
            .stdout(out_writer.try_clone()?)
            .stderr(out_writer);
        // SAFETY: setsid is safe to call between fork and exec.
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid(); // No terminal, and not part of our group.
                Ok(())
            });
        }
        let mut child = cmd.spawn()?;
        drop(cmd); // Closes our copy of the pipe, so the reader sees the end.
        let pid = child.id() as i32;
        let mut child = match engine.journal.update(|j| j.openvpn_pid = Some(pid)) {
            Ok(()) => OpenVpn(child),
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(e);
            }
        };
        if let Some(mut stdin) = child.0.stdin.take() {
            stdin.write_all(Zeroizing::new(format!("{secret}\n")).as_bytes())?;
        }
        let tx = tx.clone();
        let sink = engine.clone();
        thread::spawn(move || {
            let mut reader = BufReader::new(out);
            let mut raw = Vec::new();
            while reader.read_until(b'\n', &mut raw).is_ok_and(|n| n > 0) {
                let line = String::from_utf8_lossy(&raw).trim_end().to_string();
                raw.clear();
                sink.log(&line);
                let _ = tx.send(Msg::Log(line));
            }
        });
        Ok(child)
    }

    /// Asks OpenVPN to clean up and exit, then forces it if needed.
    fn stop(&mut self, management: Option<&mut UnixStream>) {
        match management {
            Some(m) => drop(m.write_all(b"signal SIGTERM\n")),
            None => drop(self.0.kill()),
        }
        let end = Instant::now() + Duration::from_secs(6);
        while matches!(self.0.try_wait(), Ok(None)) {
            if Instant::now() > end {
                note("OpenVPN did not stop in time; forcing it");
                let _ = self.0.kill();
                break;
            }
            thread::sleep(Duration::from_millis(30));
        }
        let _ = self.0.wait();
    }
}

impl Drop for OpenVpn {
    fn drop(&mut self) {
        // Reached early only after an error, so nothing may keep running.
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
