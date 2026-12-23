//! Records system changes before they are made, so that they can be undone
//! after a crash or a reboot.

use crate::paths::write_new;
use serde::{Deserialize, Serialize};
use std::io;
use std::path::PathBuf;
use std::sync::Mutex;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Entries {
    pub openvpn_pid: Option<i32>,
    /// Host routes to the VPN server that OpenVPN may have added.
    pub server_routes: Vec<std::net::IpAddr>,
    pub dns: Vec<DnsChange>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DnsChange {
    pub key: String,
    /// The value before our change. `None` means the key did not exist.
    pub original: Option<plist::Value>,
    pub servers: Vec<String>,
}

pub struct Journal {
    path: PathBuf,
    entries: Mutex<Entries>,
}

impl Journal {
    /// Loads what a previous run left behind.
    pub fn open(path: PathBuf) -> Self {
        let entries = std::fs::read(&path)
            .ok()
            .and_then(|b| match serde_json::from_slice(&b) {
                Ok(e) => Some(e),
                Err(e) => {
                    crate::note(format!("the journal is damaged: {e}"));
                    None
                }
            })
            .unwrap_or_default();
        Self { path, entries: Mutex::new(entries) }
    }

    pub fn get(&self) -> Entries {
        self.entries.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Saves to disk before returning, so call this before the change itself.
    pub fn update(&self, f: impl FnOnce(&mut Entries)) -> io::Result<()> {
        let mut e = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut e);
        if *e == Entries::default() {
            return match std::fs::remove_file(&self.path) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            };
        }
        write_new(&self.path, &serde_json::to_vec(&*e)?, 0o600)
    }
}
