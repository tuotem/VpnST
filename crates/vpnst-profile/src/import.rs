//! Reads a profile from disk and embeds the files it refers to.
//! Runs in the app as the normal user, never in the helper.

use crate::parse::parse_with;
use crate::{Notice, Profile, ProfileError};
use base64::Engine;
use std::io::Read;
use std::path::{Path, PathBuf};

pub const MAX_PROFILE_BYTES: usize = 1024 * 1024;
const MAX_MATERIAL_BYTES: usize = 384 * 1024;

#[derive(Debug)]
pub struct Imported {
    pub profile: Profile,
    pub notices: Vec<Notice>,
}

#[derive(Debug, thiserror::Error)]
pub enum ImportError {
    #[error(transparent)]
    Profile(#[from] ProfileError),
    #[error("Could not read \"{}\": {reason}", path.display())]
    Read { path: PathBuf, reason: String },
    /// The profile names files outside its own folder. Ask the user first.
    #[error("The profile uses files outside its folder")]
    OutsideFolder(Vec<PathBuf>),
}

/// `approved` lists the exact outside files that the user has agreed to read.
pub fn import_file(path: &Path, approved: &[PathBuf]) -> Result<Imported, ImportError> {
    let path = canonical(path)?;
    let folder = path.parent().unwrap_or(Path::new("/")).to_path_buf();
    let text = String::from_utf8(read(&path, MAX_PROFILE_BYTES)?)
        .map_err(|_| read_error(&path, "it is not a text file"))?;

    let mut outside = Vec::new();
    let mut failure = None;
    let result = parse_with(&text, &mut |line, directive, file| {
        let missing = ProfileError::ExternalFile { line, directive: directive.into() };
        let loaded = canonical(&folder.join(file)).and_then(|p| {
            if !p.starts_with(&folder) && !approved.contains(&p) {
                outside.push(p);
                return Ok(placeholder(directive));
            }
            let bytes = read(&p, MAX_MATERIAL_BYTES)?;
            if directive == "pkcs12" {
                let b64 = base64::engine::general_purpose::STANDARD.encode(bytes);
                let lines: Vec<&str> =
                    b64.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).unwrap_or("")).collect();
                return Ok(lines.join("\n") + "\n");
            }
            String::from_utf8(bytes).map_err(|_| read_error(&p, "it is not a text file"))
        });
        loaded.map_err(|e| {
            failure = Some(e);
            missing
        })
    });
    if let Some(e) = failure {
        return Err(e);
    }
    let mut parsed = result?;
    if !outside.is_empty() {
        outside.dedup();
        return Err(ImportError::OutsideFolder(outside));
    }

    // "tls-auth file 1" carries the key direction as a second value.
    let direction = text.lines().find_map(|l| {
        let mut w = l.split_whitespace();
        (w.next() == Some("tls-auth")).then(|| w.nth(1).map(str::to_string)).flatten()
    });
    if let Some(d) = direction.filter(|d| d == "0" || d == "1") {
        parsed.profile.set_key_direction(d);
    }
    if text.lines().any(|l| {
        let mut w = l.split_whitespace();
        w.next() == Some("auth-user-pass") && w.next().is_some_and(|x| !x.starts_with(['#', ';']))
    }) {
        parsed.notices.push(crate::parse::password_notice(0));
    }
    Ok(Imported { profile: parsed.profile, notices: parsed.notices })
}

impl Profile {
    fn set_key_direction(&mut self, d: String) {
        use crate::{Directive, Item};
        let exists =
            self.items.iter().any(|i| matches!(i, Item::Directive(x) if x.name == "key-direction"));
        if !exists {
            self.items.push(Item::Directive(Directive { name: "key-direction".into(), args: vec![d] }));
        }
    }
}

/// Stands in for a file that is not approved yet, so that every such file is
/// found in one pass. The result is thrown away.
fn placeholder(directive: &str) -> String {
    match directive {
        "crl-verify" => "-----BEGIN X509 CRL-----\n",
        "tls-auth" | "tls-crypt" => "-----BEGIN OpenVPN Static key V1-----\n",
        "tls-crypt-v2" => "-----BEGIN OpenVPN tls-crypt-v2 client key-----\n",
        "pkcs12" => "AAAA\n",
        _ => "-----BEGIN PRIVATE KEY-----\n",
    }
    .into()
}

fn canonical(p: &Path) -> Result<PathBuf, ImportError> {
    p.canonicalize().map_err(|e| read_error(p, &io_reason(&e)))
}

fn read(p: &Path, max: usize) -> Result<Vec<u8>, ImportError> {
    let err = |e: std::io::Error| read_error(p, &io_reason(&e));
    let meta = std::fs::metadata(p).map_err(err)?;
    if !meta.is_file() {
        return Err(read_error(p, "it is not a regular file"));
    }
    let mut buf = Vec::new();
    let file = std::fs::File::open(p).map_err(err)?;
    file.take(max as u64 + 1).read_to_end(&mut buf).map_err(err)?;
    if buf.len() > max {
        return Err(read_error(p, "it is too large"));
    }
    Ok(buf)
}

fn io_reason(e: &std::io::Error) -> String {
    match e.kind() {
        std::io::ErrorKind::NotFound => "the file was not found".into(),
        std::io::ErrorKind::PermissionDenied => "permission was denied".into(),
        _ => e.to_string(),
    }
}

fn read_error(p: &Path, reason: &str) -> ImportError {
    ImportError::Read { path: p.to_path_buf(), reason: reason.into() }
}
