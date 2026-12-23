//! Root-only folders, and the verified copy of OpenVPN that the helper runs.

use sha2::{Digest, Sha256};
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// OpenVPN is compiled with this path for its DNS hook. It has no spaces
/// because OpenVPN splits the hook command at spaces.
pub const BASE: &str = "/Library/PrivilegedHelperTools/VpnST";

const OPENVPN_SHA256: Option<&str> = option_env!("VPNST_OPENVPN_SHA256");
const DNS_HOOK_SHA256: Option<&str> = option_env!("VPNST_DNS_HOOK_SHA256");

#[derive(Debug, Clone)]
pub struct Paths {
    pub base: PathBuf,
    /// Folder with the shipped `openvpn` and `dns-updown` files.
    pub source: PathBuf,
}

impl Paths {
    pub fn bin(&self) -> PathBuf {
        self.base.join("bin")
    }
    pub fn run(&self) -> PathBuf {
        self.base.join("run")
    }
    pub fn openvpn(&self) -> PathBuf {
        self.bin().join("openvpn")
    }
    pub fn journal(&self) -> PathBuf {
        self.base.join("state/journal.json")
    }

    /// Creates the folders and refuses to use ones that others could change.
    pub fn prepare(&self) -> io::Result<()> {
        secure_dir(&self.base, 0o755)?;
        secure_dir(&self.bin(), 0o755)?;
        secure_dir(&self.run(), 0o700)?;
        secure_dir(&self.base.join("state"), 0o700)
    }

    /// Copies the shipped programs here. The app folder can be changed by any
    /// administrator, so the bytes are checked before they are ever run.
    pub fn install_programs(&self) -> io::Result<()> {
        install(&self.source.join("openvpn"), &self.openvpn(), OPENVPN_SHA256)?;
        install(&self.source.join("dns-updown"), &self.bin().join("dns-updown"), DNS_HOOK_SHA256)
    }
}

fn install(from: &Path, to: &Path, expected: Option<&str>) -> io::Result<()> {
    let expected = expected.ok_or_else(|| io::Error::other("this build has no pinned program hashes"))?;
    if fs::read(to).is_ok_and(|b| hash(&b) == expected) {
        return Ok(());
    }
    let bytes = fs::read(from)?;
    if hash(&bytes) != expected {
        return Err(io::Error::other(format!("{} was changed after VpnST was built", from.display())));
    }
    write_new(to, &bytes, 0o755)
}

fn hash(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

/// Writes a file under a temporary name, then moves it into place.
pub fn write_new(to: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    let tmp = to.with_extension("new");
    match fs::remove_file(&tmp) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut f = OpenOptions::new().write(true).create_new(true).mode(mode).open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    fs::rename(&tmp, to)
}

fn secure_dir(path: &Path, mode: u32) -> io::Result<()> {
    match DirBuilder::new().mode(mode).create(path) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
        _ => {}
    }
    let m = fs::symlink_metadata(path)?;
    // SAFETY: geteuid has no preconditions.
    let me = unsafe { libc::geteuid() };
    if !m.is_dir() || m.uid() != me || m.mode() & 0o022 != 0 {
        return Err(io::Error::other(format!("{} is not a safe folder", path.display())));
    }
    Ok(())
}
