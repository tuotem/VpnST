//! Messages between the app and the privileged helper.
//!
//! The request list is closed: connect, disconnect, status and respond.
//! No request carries a path, a program argument or a raw OpenVPN option.

#[cfg(target_os = "macos")]
pub mod xpc;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const PROTOCOL_VERSION: u32 = 1;
pub const MAX_MESSAGE_BYTES: usize = 2 * 1024 * 1024;
pub const HELPER_ID: &str = "com.vpnst.helper";
pub const APP_ID: &str = "com.vpnst.app";
/// The helper disconnects if the app has not asked for status for this long.
pub const APP_LOST_SECS: u64 = 60;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub version: u32,
    pub request: Request,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Connect { profile_id: String, profile: String },
    Disconnect,
    Status { log_after: u64 },
    Respond { prompt_id: u64, answer: Answer },
}

/// A reply to a login prompt. Wiped from memory after use.
#[derive(Clone, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct Answer {
    #[serde(default)]
    pub username: String,
    /// Account password or private key passphrase.
    #[serde(default)]
    pub password: String,
    /// One-time code.
    #[serde(default)]
    pub code: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Reply {
    Ok,
    Status(Box<Status>),
    Error { error: Failure },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    #[default]
    Disconnected,
    Connecting,
    Connected,
    Reconnecting,
    Disconnecting,
    Error,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Status {
    pub helper_version: String,
    pub state: State,
    pub profile_id: Option<String>,
    pub vpn_ip: Option<String>,
    pub vpn_ip6: Option<String>,
    pub server: Option<String>,
    pub connected_secs: Option<u64>,
    pub bytes_in: u64,
    pub bytes_out: u64,
    /// Bytes per second.
    pub rate_in: u64,
    pub rate_out: u64,
    pub prompt: Option<Prompt>,
    pub error: Option<Failure>,
    /// The VPN works, but something needs the user's attention.
    pub warning: Option<ErrorCode>,
    pub log: Vec<LogLine>,
    /// Number of the next log line. It drops when the helper restarts.
    pub log_next: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogLine {
    pub seq: u64,
    pub unix_time: u64,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Prompt {
    pub id: u64,
    pub kind: PromptKind,
    /// The previous answer was refused.
    pub retry: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PromptKind {
    /// User name and password, plus a one-time code if `challenge` is set.
    Login { challenge: Option<Challenge> },
    /// A code that the server asked for after the password.
    Code { challenge: Challenge },
    KeyPassphrase,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Challenge {
    pub text: String,
    /// The typed answer may be shown on screen.
    pub echo: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    BadRequest,
    VersionMismatch,
    NotAllowed,
    Busy,
    NoPrompt,
    InvalidProfile,
    InvalidAnswer,
    EngineFailed,
    AuthFailed,
    ServerNotFound,
    ServerUnreachable,
    CertificateInvalid,
    TlsFailed,
    Timeout,
    DnsFailed,
    RouteFailed,
    UnsupportedLogin,
    /// Set by the app: the helper restarted during a VPN session.
    HelperRestarted,
    Internal,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
#[error("{code:?}: {detail}")]
pub struct Failure {
    pub code: ErrorCode,
    pub detail: String,
}

impl Failure {
    pub fn new(code: ErrorCode, detail: impl Into<String>) -> Self {
        Self { code, detail: detail.into() }
    }
}

pub fn decode_request(bytes: &[u8]) -> Result<Request, Failure> {
    #[derive(Deserialize)]
    struct Version {
        version: u32,
    }
    let bad = |_| Failure::new(ErrorCode::BadRequest, "The request is not valid");
    if bytes.len() > MAX_MESSAGE_BYTES {
        return Err(Failure::new(ErrorCode::BadRequest, "The request is too large"));
    }
    let v: Version = serde_json::from_slice(bytes).map_err(bad)?;
    if v.version != PROTOCOL_VERSION {
        return Err(Failure::new(
            ErrorCode::VersionMismatch,
            "The app and its helper are different versions",
        ));
    }
    Ok(serde_json::from_slice::<Envelope>(bytes).map_err(bad)?.request)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_round_trip() {
        let e = Envelope { version: PROTOCOL_VERSION, request: Request::Status { log_after: 7 } };
        let r = decode_request(&serde_json::to_vec(&e).unwrap()).unwrap();
        assert!(matches!(r, Request::Status { log_after: 7 }));
    }

    #[test]
    fn unknown_commands_fields_and_versions_fail() {
        for (json, code) in [
            (r#"{"version":1,"request":{"cmd":"exec","path":"/bin/sh"}}"#, ErrorCode::BadRequest),
            (r#"{"version":1,"request":{"cmd":"connect","profile_id":"a","profile":"b","args":["x"]}}"#, ErrorCode::BadRequest),
            (r#"{"version":1,"request":{"cmd":"disconnect"},"extra":1}"#, ErrorCode::BadRequest),
            (r#"{"version":2,"request":{"cmd":"new_thing"}}"#, ErrorCode::VersionMismatch),
            ("nonsense", ErrorCode::BadRequest),
        ] {
            assert_eq!(decode_request(json.as_bytes()).err().unwrap().code, code, "{json}");
        }
    }
}
