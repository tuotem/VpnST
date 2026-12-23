use signal_hook::consts::{SIGINT, SIGTERM};
use std::path::PathBuf;
use vpnst_helper::dns::SystemStore;
use vpnst_helper::engine::{Config, Engine};
use vpnst_helper::paths::{Paths, BASE};
use vpnst_helper::service;
use vpnst_ipc::{xpc, HELPER_ID};
use zeroize::Zeroize;

fn main() {
    if let Err(e) = run() {
        eprintln!("vpnst-helper: {e}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let source = std::env::current_exe()?.canonicalize()?.parent().ok_or("no program folder")?.to_path_buf();
    #[allow(unused_mut)]
    let mut config = Config::new(Paths { base: PathBuf::from(BASE), source });
    #[allow(unused_mut)]
    let mut requirement = None;

    #[cfg(feature = "dev")]
    if let Some(base) = std::env::args().nth(1).and_then(|a| a.strip_prefix("--test-base=").map(PathBuf::from)) {
        // Tests only. Without root this can change nothing on the system.
        if unsafe { libc::geteuid() } == 0 {
            return Err("test mode must not run as root".into());
        }
        config.paths.base = base;
        config.null_tunnel = true;
        requirement = Some(None);
    }

    let requirement: Option<String> = match requirement {
        Some(r) => r,
        None => Some(app_requirement()?),
    };
    if !config.null_tunnel && unsafe { libc::geteuid() } != 0 {
        return Err("the helper must run as root".into());
    }

    let mut signals = signal_hook::iterator::Signals::new([SIGTERM, SIGINT])?;
    let engine = Engine::start(config, Box::new(SystemStore))?;
    let served = engine.clone();
    xpc::listen(HELPER_ID, requirement.as_deref(), move |uid, request| {
        let mut request = request.to_vec();
        let reply = service::handle(&served, uid, service::console_user(), &request);
        request.zeroize();
        reply
    })?;
    signals.forever().next();
    engine.shut_down();
    Ok(())
}

/// The code signature that the app must have.
#[cfg(not(feature = "dev"))]
fn app_requirement() -> Result<String, Box<dyn std::error::Error>> {
    let team = option_env!("VPNST_TEAM_ID").ok_or("this build has no Team ID")?;
    if team.len() != 10 || !team.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err("the Team ID is not valid".into());
    }
    // Signed by this team with a Developer ID certificate issued by Apple.
    Ok(format!(
        "anchor apple generic and identifier \"{}\" and certificate leaf[subject.OU] = \"{team}\" \
         and certificate 1[field.1.2.840.113635.100.6.2.6] exists \
         and certificate leaf[field.1.2.840.113635.100.6.1.13] exists",
        vpnst_ipc::APP_ID
    ))
}

/// Development builds have no Apple certificate. The install script pins the
/// exact app build in a file that only root can change.
#[cfg(feature = "dev")]
fn app_requirement() -> Result<String, Box<dyn std::error::Error>> {
    use std::os::unix::fs::MetadataExt;
    let path = PathBuf::from(BASE).join("dev-client-requirement");
    let m = std::fs::symlink_metadata(&path)?;
    if !m.is_file() || m.uid() != 0 || m.mode() & 0o022 != 0 {
        return Err("the development requirement file is not safe".into());
    }
    let text = std::fs::read_to_string(&path)?.trim().to_string();
    if !text.contains("cdhash") {
        return Err("the development requirement must pin a cdhash".into());
    }
    Ok(text)
}
