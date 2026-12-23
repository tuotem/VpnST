//! Decides who may ask for what, then passes the request to the engine.

use crate::engine::Engine;
use std::sync::Arc;
use vpnst_ipc::{decode_request, ErrorCode, Failure, Reply, Request, State, Status};
use zeroize::Zeroize;

/// Returns the user ID at the screen, or `None` at the login window.
pub fn console_user() -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/dev/console").ok().map(|m| m.uid()).filter(|uid| *uid != 0)
}

pub fn handle(engine: &Arc<Engine>, uid: u32, console: Option<u32>, request: &[u8]) -> Vec<u8> {
    let reply = respond(engine, uid, console, request).unwrap_or_else(|error| Reply::Error { error });
    serde_json::to_vec(&reply).unwrap_or_default()
}

fn respond(engine: &Arc<Engine>, uid: u32, console: Option<u32>, bytes: &[u8]) -> Result<Reply, Failure> {
    let owner = engine.owner();
    let is_owner = owner == Some(uid);
    if !is_owner && console != Some(uid) {
        return Err(Failure::new(ErrorCode::NotAllowed, "Only the user at the screen can control the VPN"));
    }
    let request = decode_request(bytes)?;
    if owner.is_some() && !is_owner {
        // Say that the VPN is in use, but nothing about it.
        return match request {
            Request::Status { .. } => Ok(Reply::Status(Box::new(Status {
                helper_version: env!("CARGO_PKG_VERSION").into(),
                state: State::Error,
                error: Some(Failure::new(ErrorCode::Busy, "Another user of this computer is using the VPN")),
                ..Status::default()
            }))),
            _ => Err(Failure::new(ErrorCode::Busy, "Another user of this computer is using the VPN")),
        };
    }
    match request {
        Request::Status { log_after } => Ok(Reply::Status(Box::new(engine.status(log_after)))),
        Request::Disconnect => {
            engine.disconnect();
            Ok(Reply::Ok)
        }
        Request::Respond { prompt_id, answer } => engine.answer(prompt_id, answer).map(|()| Reply::Ok),
        Request::Connect { profile_id, mut profile } => {
            let valid_id = (1..=64).contains(&profile_id.len())
                && profile_id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
            if !valid_id {
                return Err(Failure::new(ErrorCode::BadRequest, "The profile ID is not valid"));
            }
            let parsed = vpnst_profile::parse(&profile);
            profile.zeroize();
            let parsed = parsed.map_err(|e| Failure::new(ErrorCode::InvalidProfile, e.to_string()))?;
            engine.connect(uid, profile_id, parsed.profile).map(|()| Reply::Ok)
        }
    }
}
