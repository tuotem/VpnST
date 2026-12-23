mod helper;
mod store;

use helper::HelperState;
use serde::Serialize;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Duration;
use store::{Entry, Store};
use tauri::{AppHandle, Emitter, Manager, RunEvent};
use tauri_plugin_dialog::DialogExt;
use vpnst_ipc::{Answer, ErrorCode, Failure, Reply, Request, State as VpnState, Status};
use vpnst_profile::{import_file, ImportError, Notice, ProfileError};

type AppState<'a> = tauri::State<'a, App>;

struct App {
    store: Store,
    /// Log lines up to this number were already sent to the window.
    log_seen: AtomicU64,
    /// Sent again when the window asks for it.
    last: Mutex<Option<Update>>,
}

/// An error that the window can translate by its code.
#[derive(Debug, Clone, Serialize)]
struct UiError {
    code: String,
    detail: String,
}

impl UiError {
    fn new(code: &str, detail: impl ToString) -> Self {
        Self { code: code.into(), detail: detail.to_string() }
    }
}
impl From<std::io::Error> for UiError {
    fn from(e: std::io::Error) -> Self {
        Self::new("storage", e)
    }
}
impl From<Failure> for UiError {
    fn from(f: Failure) -> Self {
        let code = serde_json::to_value(f.code).ok().and_then(|v| v.as_str().map(String::from));
        Self { code: code.unwrap_or_default(), detail: f.detail }
    }
}
impl From<ImportError> for UiError {
    fn from(e: ImportError) -> Self {
        let code = match &e {
            ImportError::Profile(ProfileError::Forbidden { .. }) => "profile_forbidden",
            ImportError::Profile(_) => "profile_invalid",
            ImportError::Read { .. } | ImportError::OutsideFolder(_) => "profile_file",
        };
        Self::new(code, e)
    }
}

#[derive(Clone, Serialize)]
struct Update {
    helper: HelperState,
    status: Status,
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum ImportResult {
    Imported { profile: Entry, notices: Vec<Notice> },
    /// The profile names files outside its folder. The user decides.
    NeedsApproval { path: PathBuf, files: Vec<PathBuf> },
}

#[tauri::command]
fn list_profiles(app: AppState) -> Result<Vec<Entry>, UiError> {
    Ok(app.store.list()?)
}

#[tauri::command]
async fn pick_profile(handle: AppHandle) -> Option<PathBuf> {
    let (tx, rx) = std::sync::mpsc::channel();
    handle
        .dialog()
        .file()
        .add_filter("OpenVPN", &["ovpn", "conf"])
        .pick_file(move |f| drop(tx.send(f)));
    let picked = tauri::async_runtime::spawn_blocking(move || rx.recv().ok().flatten()).await.ok()??;
    picked.into_path().ok()
}

#[tauri::command]
async fn import_profile(path: PathBuf, approved: Vec<PathBuf>, app: AppState<'_>) -> Result<ImportResult, UiError> {
    match import_file(&path, &approved) {
        Ok(i) => {
            let name = path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
            let profile = app.store.add(&name, &i.profile)?;
            Ok(ImportResult::Imported { profile, notices: i.notices })
        }
        Err(ImportError::OutsideFolder(files)) => Ok(ImportResult::NeedsApproval { path, files }),
        Err(e) => Err(e.into()),
    }
}

#[tauri::command]
fn rename_profile(id: String, name: String, app: AppState) -> Result<(), UiError> {
    Ok(app.store.rename(&id, &name)?)
}

#[tauri::command]
fn set_favorite(id: String, favorite: bool, app: AppState) -> Result<(), UiError> {
    Ok(app.store.set_favorite(&id, favorite)?)
}

#[tauri::command]
fn delete_profile(id: String, app: AppState) -> Result<(), UiError> {
    let last = app.last.lock().unwrap_or_else(|e| e.into_inner());
    let in_use = last.as_ref().is_some_and(|u| {
        u.status.profile_id.as_deref() == Some(&id)
            && !matches!(u.status.state, VpnState::Disconnected | VpnState::Error)
    });
    if in_use {
        return Err(UiError::new("profile_in_use", "Disconnect before you delete this profile"));
    }
    Ok(app.store.delete(&id)?)
}

async fn request(r: Request) -> Result<(), UiError> {
    let reply = tauri::async_runtime::spawn_blocking(move || helper::send(r))
        .await
        .map_err(|e| UiError::new("internal", e))?;
    match reply {
        Some(Ok(_)) => Ok(()),
        Some(Err(f)) => Err(f.into()),
        None => Err(UiError::new("helper_unreachable", "The VpnST helper is not running")),
    }
}

#[tauri::command]
async fn connect(id: String, app: AppState<'_>) -> Result<(), UiError> {
    let profile = app.store.text(&id)?;
    request(Request::Connect { profile_id: id, profile }).await
}

#[tauri::command]
async fn disconnect() -> Result<(), UiError> {
    request(Request::Disconnect).await
}

#[tauri::command]
async fn respond(prompt_id: u64, answer: Answer) -> Result<(), UiError> {
    request(Request::Respond { prompt_id, answer }).await
}

/// Called when the window (re)loads: sends the state and the whole log again.
#[tauri::command]
fn refresh(app: AppState) -> Option<Update> {
    app.log_seen.store(0, Ordering::Relaxed);
    app.last.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

#[tauri::command]
fn install_helper() -> Result<(), UiError> {
    helper::install().map_err(|e| UiError::new("helper_install", e))
}

#[tauri::command]
fn open_helper_settings() {
    helper::open_settings();
}

/// Notices when the helper lost a session. A helper that just started knows no
/// profile, but after a normal disconnect it still names the last one.
#[derive(Default)]
struct Watch {
    active: Option<String>,
}

impl Watch {
    fn check(&mut self, status: &mut Status) {
        match status.state {
            VpnState::Disconnected if status.profile_id.is_none() => {
                if let Some(id) = &self.active {
                    status.state = VpnState::Error;
                    status.profile_id = Some(id.clone());
                    status.error = Some(Failure::new(
                        ErrorCode::HelperRestarted,
                        "The helper stopped, so the VPN was closed and your normal network settings were restored",
                    ));
                }
            }
            VpnState::Disconnected | VpnState::Disconnecting | VpnState::Error => self.active = None,
            VpnState::Connecting | VpnState::Connected | VpnState::Reconnecting => {
                self.active.clone_from(&status.profile_id);
            }
        }
    }
}

/// Asks the helper for its status. This also tells it that the app is alive.
fn poll(handle: AppHandle) {
    let mut watch = Watch::default();
    loop {
        let app = handle.state::<App>();
        let seen = app.log_seen.load(Ordering::Relaxed);
        let (helper, mut status) = match helper::send(Request::Status { log_after: seen }) {
            Some(Ok(Reply::Status(s))) => (HelperState::Ready, *s),
            Some(Err(f)) => {
                (HelperState::Ready, Status { state: VpnState::Error, error: Some(f), ..Status::default() })
            }
            _ => (helper::missing_state(), Status::default()),
        };
        // While the helper is away, nobody knows yet whether the VPN is off.
        if helper == HelperState::Ready {
            watch.check(&mut status);
        }
        // A lower number means that the helper restarted. Start over.
        let next = if status.log_next <= seen { 0 } else { status.log_next.saturating_sub(1) };
        // If the window reloaded meanwhile, its request for a full log wins.
        let _ = app.log_seen.compare_exchange(seen, next, Ordering::Relaxed, Ordering::Relaxed);
        let settled = matches!(status.state, VpnState::Connected | VpnState::Disconnected | VpnState::Error);
        let update = Update { helper, status };
        let _ = handle.emit("vpn-status", &update);
        *app.last.lock().unwrap_or_else(|e| e.into_inner()) =
            Some(Update { status: Status { log: Vec::new(), ..update.status }, ..update });
        std::thread::sleep(Duration::from_millis(if settled { 1000 } else { 300 }));
    }
}

pub fn run() {
    // The test lab runs beside a normal copy, with its own data and helper.
    #[cfg(feature = "dev")]
    let only_copy = std::env::var_os("VPNST_TEST_DATA").is_none();
    #[cfg(not(feature = "dev"))]
    let only_copy = true;

    let mut builder = tauri::Builder::default();
    if only_copy {
        builder = builder.plugin(tauri_plugin_single_instance::init(|handle, _, _| {
            if let Some(w) = handle.get_webview_window("main") {
                let _ = w.unminimize();
                let _ = w.set_focus();
            }
        }));
    }
    builder
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            #[allow(unused_mut)]
            let mut dir = app.path().app_data_dir()?.join("profiles");
            #[cfg(feature = "dev")]
            if let Some(d) = std::env::var_os("VPNST_TEST_DATA") {
                dir = d.into();
            }
            app.manage(App { store: Store::open(dir)?, log_seen: AtomicU64::new(0), last: Mutex::new(None) });
            let handle = app.handle().clone();
            std::thread::spawn(move || poll(handle));
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            list_profiles, pick_profile, import_profile, rename_profile, set_favorite, delete_profile,
            connect, disconnect, respond, refresh, install_helper, open_helper_settings
        ])
        .build(tauri::generate_context!())
        .expect("VpnST could not start")
        .run(|_, event| {
            if let RunEvent::Exit = event {
                let _ = helper::send(Request::Disconnect);
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seen(watch: &mut Watch, state: VpnState, profile: Option<&str>) -> Status {
        let mut s = Status { state, profile_id: profile.map(Into::into), ..Status::default() };
        watch.check(&mut s);
        s
    }

    #[test]
    fn a_lost_session_is_reported_until_the_next_one() {
        let mut w = Watch::default();
        assert_eq!(seen(&mut w, VpnState::Disconnected, None).state, VpnState::Disconnected);
        seen(&mut w, VpnState::Connected, Some("a"));
        for _ in 0..2 {
            let s = seen(&mut w, VpnState::Disconnected, None);
            assert_eq!((s.state, s.profile_id.as_deref()), (VpnState::Error, Some("a")));
            assert_eq!(s.error.unwrap().code, ErrorCode::HelperRestarted);
        }
        assert!(seen(&mut w, VpnState::Connecting, Some("b")).error.is_none());
    }

    #[test]
    fn a_normal_disconnect_is_not_an_error() {
        let mut w = Watch::default();
        seen(&mut w, VpnState::Connected, Some("a"));
        seen(&mut w, VpnState::Disconnected, Some("a"));
        assert_eq!(seen(&mut w, VpnState::Disconnected, None).state, VpnState::Disconnected);
    }
}
