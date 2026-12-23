//! Talks to the privileged helper and registers it with macOS.

use serde::Serialize;
use std::sync::mpsc::{sync_channel, RecvTimeoutError};
use std::time::Duration;
use vpnst_ipc::{xpc, Envelope, ErrorCode, Failure, Reply, Request, HELPER_ID, PROTOCOL_VERSION};
use zeroize::Zeroize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "dev", allow(dead_code))]
pub enum HelperState {
    Ready,
    /// Not installed yet.
    Missing,
    /// Installed, but the user must allow it in System Settings.
    NeedsApproval,
    /// Installed, but it does not answer.
    Unreachable,
}

/// `None` means that the helper could not be reached.
pub fn send(request: Request) -> Option<Result<Reply, Failure>> {
    let mut bytes = serde_json::to_vec(&Envelope { version: PROTOCOL_VERSION, request }).ok()?;
    let (tx, rx) = sync_channel(1);
    // XPC has no timeout of its own, so wait on another thread.
    std::thread::spawn(move || {
        let requirement = helper_requirement();
        let reply = xpc::call(HELPER_ID, system_service(), requirement.as_deref(), &bytes);
        bytes.zeroize();
        let _ = tx.send(reply);
    });
    let reply = match rx.recv_timeout(Duration::from_secs(5)) {
        Ok(Ok(r)) => r,
        Ok(Err(_)) | Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => return None,
    };
    Some(match serde_json::from_slice(&reply) {
        Ok(Reply::Error { error }) => Err(error),
        Ok(r) => Ok(r),
        Err(_) => Err(Failure::new(ErrorCode::VersionMismatch, "The app and its helper are different versions")),
    })
}

#[cfg(feature = "dev")]
fn system_service() -> bool {
    std::env::var_os("VPNST_TEST_HELPER").is_none()
}
#[cfg(not(feature = "dev"))]
fn system_service() -> bool {
    true
}

#[cfg(feature = "dev")]
fn helper_requirement() -> Option<String> {
    None
}
#[cfg(not(feature = "dev"))]
fn helper_requirement() -> Option<String> {
    // An empty Team ID matches no signature, so a wrong build fails safely.
    Some(format!(
        "anchor apple generic and identifier \"{HELPER_ID}\" and certificate leaf[subject.OU] = \"{}\"",
        option_env!("VPNST_TEAM_ID").unwrap_or("")
    ))
}

/// Why the helper does not answer.
#[cfg(feature = "dev")]
pub fn missing_state() -> HelperState {
    HelperState::Missing
}

#[cfg(feature = "dev")]
pub fn install() -> Result<(), String> {
    Err("This is a test build. Run install-helper.sh from the download in Terminal, or scripts/dev-install-helper.sh if you built VpnST yourself".into())
}

#[cfg(not(feature = "dev"))]
fn service() -> objc2::rc::Retained<objc2_service_management::SMAppService> {
    let name = objc2_foundation::NSString::from_str("com.vpnst.helper.plist");
    // SAFETY: the plist name is a valid string.
    unsafe { objc2_service_management::SMAppService::daemonServiceWithPlistName(&name) }
}

#[cfg(not(feature = "dev"))]
pub fn missing_state() -> HelperState {
    use objc2_service_management::SMAppServiceStatus as S;
    // SAFETY: reading the status has no preconditions.
    match unsafe { service().status() } {
        S::Enabled => HelperState::Unreachable,
        S::RequiresApproval => HelperState::NeedsApproval,
        _ => HelperState::Missing,
    }
}

#[cfg(not(feature = "dev"))]
pub fn install() -> Result<(), String> {
    // SAFETY: plain registration call.
    let result = unsafe { service().registerAndReturnError() };
    match result {
        Err(e) if missing_state() != HelperState::NeedsApproval => Err(e.localizedDescription().to_string()),
        _ => Ok(()),
    }
}

pub fn open_settings() {
    #[cfg(target_os = "macos")]
    // SAFETY: opens System Settings; no preconditions.
    unsafe {
        objc2_service_management::SMAppService::openSystemSettingsLoginItems()
    };
}
