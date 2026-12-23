//! The parts of OpenVPN's management protocol that a client needs.

use base64::{engine::general_purpose::STANDARD, Engine};
use zeroize::Zeroizing;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    State(StateEvent),
    ByteCount { rx: u64, tx: u64 },
    /// OpenVPN waits before (re)connecting, ideally for this many seconds.
    Hold { wait_secs: u64 },
    NeedLogin { realm: String, challenge: Option<StaticChallenge> },
    NeedPassword { realm: String },
    AuthFailed { realm: String, challenge: Option<DynamicChallenge> },
    Fatal(String),
    /// The server wants a web page or another flow we do not support.
    Info(String),
    /// Replies and events that need no action.
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StateEvent {
    pub name: String,
    pub detail: String,
    pub ip: Option<String>,
    pub server: Option<String>,
    pub ip6: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticChallenge {
    pub text: String,
    pub echo: bool,
    /// Append the code to the password instead of using the SCRV1 format.
    pub concat: bool,
}

#[derive(Clone, PartialEq, Eq)]
pub struct DynamicChallenge {
    pub text: String,
    pub echo: bool,
    pub state_id: String,
    pub username: String,
}

// The state ID works like a session secret, so keep it out of debug output.
impl std::fmt::Debug for DynamicChallenge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DynamicChallenge({:?})", self.text)
    }
}

pub fn parse(line: &str) -> Event {
    let Some((kind, rest)) = line.strip_prefix('>').and_then(|l| l.split_once(':')) else {
        return Event::Other;
    };
    match kind {
        "STATE" => {
            let f: Vec<&str> = rest.split(',').collect();
            let get = |i: usize| f.get(i).filter(|s| !s.is_empty()).map(|s| s.to_string());
            Event::State(StateEvent {
                name: get(1).unwrap_or_default(),
                detail: get(2).unwrap_or_default(),
                ip: get(3),
                server: get(4),
                ip6: get(8),
            })
        }
        "BYTECOUNT" => match rest.split_once(',').map(|(a, b)| (a.parse(), b.parse())) {
            Some((Ok(rx), Ok(tx))) => Event::ByteCount { rx, tx },
            _ => Event::Other,
        },
        "HOLD" => Event::Hold {
            wait_secs: rest.rsplit(':').next().and_then(|n| n.parse().ok()).unwrap_or(0),
        },
        "PASSWORD" => password(rest),
        "FATAL" => Event::Fatal(rest.into()),
        "INFOMSG" => Event::Info(rest.into()),
        _ => Event::Other,
    }
}

fn password(rest: &str) -> Event {
    if let Some(r) = rest.strip_prefix("Need '") {
        let Some((realm, tail)) = r.split_once('\'') else { return Event::Other };
        let realm = realm.to_string();
        if !tail.starts_with(" username/password") {
            return Event::NeedPassword { realm };
        }
        let challenge = tail.split_once(" SC:").and_then(|(_, sc)| {
            let (flag, text) = sc.split_once(',')?;
            let flag: u8 = flag.parse().ok()?;
            Some(StaticChallenge { text: text.into(), echo: flag & 1 != 0, concat: flag & 2 != 0 })
        });
        return Event::NeedLogin { realm, challenge };
    }
    if let Some(r) = rest.strip_prefix("Verification Failed: ") {
        let challenge = r.find("CRV1:").and_then(|i| dynamic(r[i + 5..].trim_end_matches("']")));
        let realm = match r.strip_prefix('\'').and_then(|r| r.split_once('\'')) {
            Some((realm, _)) => realm.to_string(),
            None => "Auth".into(),
        };
        return Event::AuthFailed { realm, challenge };
    }
    Event::Other // "Auth-Token:" carries a secret and needs no action.
}

fn dynamic(s: &str) -> Option<DynamicChallenge> {
    let mut p = s.splitn(4, ':');
    let (flags, state_id, user, text) = (p.next()?, p.next()?, p.next()?, p.next()?);
    let username = String::from_utf8(STANDARD.decode(user).ok()?).ok()?;
    Some(DynamicChallenge {
        text: text.into(),
        echo: flags.split(',').any(|f| f == "E"),
        state_id: state_id.into(),
        username,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("The text is too long or contains characters that OpenVPN does not accept")]
pub struct BadValue;

/// Longest user name, password or code. OpenVPN reads lines of 1024 bytes.
pub const MAX_VALUE: usize = 256;

fn quoted(s: &str) -> Result<Zeroizing<String>, BadValue> {
    if s.chars().any(char::is_control) {
        return Err(BadValue); // A line break could start another command.
    }
    // Reserve enough space up front, so no unwiped copy is left by growing.
    let mut out = Zeroizing::new(String::with_capacity(s.len() * 2 + 2));
    out.push('"');
    for c in s.chars() {
        if c == '"' || c == '\\' {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    Ok(out)
}

fn limited(s: &str) -> Result<&str, BadValue> {
    if s.len() <= MAX_VALUE { Ok(s) } else { Err(BadValue) }
}

fn command(verb: &str, realm: &str, value: &str) -> Result<Zeroizing<String>, BadValue> {
    let (realm, value) = (quoted(realm)?, quoted(value)?);
    let line = Zeroizing::new(format!("{verb} {} {}\n", *realm, *value));
    if line.len() > 1000 { Err(BadValue) } else { Ok(line) }
}

pub fn username(realm: &str, name: &str) -> Result<Zeroizing<String>, BadValue> {
    command("username", realm, limited(name)?)
}

pub fn passphrase(realm: &str, pass: &str) -> Result<Zeroizing<String>, BadValue> {
    command("password", realm, limited(pass)?)
}

/// The password line for a login, with the one-time code when there is one.
pub fn login_password(
    realm: &str,
    pass: &str,
    challenge: Option<&StaticChallenge>,
    code: &str,
) -> Result<Zeroizing<String>, BadValue> {
    let (pass, code) = (limited(pass)?, limited(code)?);
    let value = match challenge {
        None => Zeroizing::new(pass.to_string()),
        Some(c) if c.concat => Zeroizing::new(format!("{pass}{code}")),
        Some(_) => {
            let (p, c) = (Zeroizing::new(STANDARD.encode(pass)), Zeroizing::new(STANDARD.encode(code)));
            Zeroizing::new(format!("SCRV1:{}:{}", *p, *c))
        }
    };
    command("password", realm, &value)
}

pub fn dynamic_password(
    realm: &str,
    c: &DynamicChallenge,
    code: &str,
) -> Result<Zeroizing<String>, BadValue> {
    let value = Zeroizing::new(format!("CRV1::{}::{}", c.state_id, limited(code)?));
    command("password", realm, &value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_real_events() {
        let Event::State(s) = parse(">STATE:1797947702,CONNECTED,SUCCESS,10.29.41.2,127.0.0.1,21191,,") else { panic!() };
        assert_eq!((s.name.as_str(), s.ip.as_deref(), s.server.as_deref()), ("CONNECTED", Some("10.29.41.2"), Some("127.0.0.1")));
        assert_eq!(parse(">BYTECOUNT:11479,11382"), Event::ByteCount { rx: 11479, tx: 11382 });
        assert_eq!(parse(">HOLD:Waiting for hold release:2"), Event::Hold { wait_secs: 2 });
        assert_eq!(parse(">PASSWORD:Need 'Auth' username/password"), Event::NeedLogin { realm: "Auth".into(), challenge: None });
        assert_eq!(parse(">PASSWORD:Need 'Private Key' password"), Event::NeedPassword { realm: "Private Key".into() });
        assert_eq!(parse(">PASSWORD:Verification Failed: 'Auth'"), Event::AuthFailed { realm: "Auth".into(), challenge: None });
        assert_eq!(parse("SUCCESS: x"), Event::Other);
    }

    #[test]
    fn parses_challenges() {
        let Event::NeedLogin { challenge: Some(c), .. } = parse(">PASSWORD:Need 'Auth' username/password SC:3,Enter PIN, please") else { panic!() };
        assert_eq!(c, StaticChallenge { text: "Enter PIN, please".into(), echo: true, concat: true });
        for line in [
            ">PASSWORD:Verification Failed: ['CRV1:R,E:Om01:Y3Ix:Please: enter PIN']",
            ">PASSWORD:Verification Failed: 'Auth' ['CRV1:R,E:Om01:Y3Ix:Please: enter PIN']",
        ] {
            let Event::AuthFailed { realm, challenge: Some(c) } = parse(line) else { panic!("{line}") };
            assert_eq!((realm.as_str(), c.username.as_str(), c.state_id.as_str(), c.text.as_str(), c.echo), ("Auth", "cr1", "Om01", "Please: enter PIN", true));
            assert_eq!(dynamic_password("Auth", &c, "123").unwrap().as_str(), "password \"Auth\" \"CRV1::Om01::123\"\n");
        }
    }

    #[test]
    fn values_cannot_inject_commands() {
        assert_eq!(username("Auth", "a\nsignal SIGTERM"), Err(BadValue));
        assert_eq!(login_password("Auth", "a\rb", None, ""), Err(BadValue));
        assert_eq!(username("Auth", &"x".repeat(257)), Err(BadValue));
        assert_eq!(username("Auth", "a\"b\\").unwrap().as_str(), "username \"Auth\" \"a\\\"b\\\\\"\n");
    }

    #[test]
    fn static_challenge_formats() {
        let mut c = StaticChallenge { text: String::new(), echo: false, concat: false };
        assert_eq!(login_password("Auth", "bar", Some(&c), "8675309").unwrap().as_str(), "password \"Auth\" \"SCRV1:YmFy:ODY3NTMwOQ==\"\n");
        c.concat = true;
        assert_eq!(login_password("Auth", "bar", Some(&c), "86").unwrap().as_str(), "password \"Auth\" \"bar86\"\n");
    }
}
