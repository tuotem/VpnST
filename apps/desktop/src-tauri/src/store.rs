//! Profiles on disk. Folders are 0700 and files 0600, so other users of this
//! computer cannot read the private keys.

use serde::{Deserialize, Serialize};
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::Mutex;
use vpnst_profile::Profile;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    pub id: String,
    pub name: String,
    pub servers: Vec<String>,
    pub favorite: bool,
}

pub struct Store {
    dir: PathBuf,
    lock: Mutex<()>,
}

impl Store {
    pub fn open(dir: PathBuf) -> io::Result<Self> {
        DirBuilder::new().recursive(true).mode(0o700).create(&dir)?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        Ok(Self { dir, lock: Mutex::new(()) })
    }

    pub fn list(&self) -> io::Result<Vec<Entry>> {
        match fs::read(self.dir.join("index.json")) {
            Ok(b) => Ok(serde_json::from_slice(&b)?),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(e),
        }
    }

    pub fn add(&self, name: &str, profile: &Profile) -> io::Result<Entry> {
        let entry = Entry {
            id: uuid::Uuid::new_v4().to_string(),
            name: clean_name(name).unwrap_or_else(|| "VPN".into()),
            servers: profile.servers().into_iter().map(String::from).collect(),
            favorite: false,
        };
        self.write(&format!("{}.ovpn", entry.id), profile.render().as_bytes())?;
        self.edit(|l| {
            l.push(entry.clone());
            true
        })?;
        Ok(entry)
    }

    pub fn text(&self, id: &str) -> io::Result<String> {
        fs::read_to_string(self.profile_path(id)?)
    }

    pub fn rename(&self, id: &str, name: &str) -> io::Result<()> {
        let name = clean_name(name)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Enter a name"))?;
        self.edit(|l| l.iter_mut().find(|e| e.id == id).map(|e| e.name = name).is_some())
    }

    pub fn set_favorite(&self, id: &str, on: bool) -> io::Result<()> {
        self.edit(|l| l.iter_mut().find(|e| e.id == id).map(|e| e.favorite = on).is_some())
    }

    pub fn delete(&self, id: &str) -> io::Result<()> {
        let path = self.profile_path(id)?;
        self.edit(|l| {
            let before = l.len();
            l.retain(|e| e.id != id);
            l.len() < before
        })?;
        fs::remove_file(path)
    }

    /// Accepts only IDs from the list, so an ID can never act as a path.
    fn profile_path(&self, id: &str) -> io::Result<PathBuf> {
        if self.list()?.iter().any(|e| e.id == id) && uuid::Uuid::parse_str(id).is_ok() {
            Ok(self.dir.join(format!("{id}.ovpn")))
        } else {
            Err(missing())
        }
    }

    fn edit(&self, f: impl FnOnce(&mut Vec<Entry>) -> bool) -> io::Result<()> {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut list = self.list()?;
        if !f(&mut list) {
            return Err(missing());
        }
        self.write("index.json", &serde_json::to_vec_pretty(&list)?)
    }

    fn write(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        let tmp = self.dir.join(format!(".{name}.{}", uuid::Uuid::new_v4()));
        let mut f = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        fs::rename(tmp, self.dir.join(name))
    }
}

fn missing() -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, "This profile no longer exists")
}

fn clean_name(name: &str) -> Option<String> {
    let n: String = name.chars().filter(|c| !c.is_control()).take(80).collect();
    let n = n.trim();
    (!n.is_empty()).then(|| n.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEXT: &str = "client\ndev tun\nremote vpn.example.com 1194\n<ca>\n-----BEGIN CERTIFICATE-----\nAA\n</ca>\n";

    #[test]
    fn full_life_of_a_profile() {
        let d = tempfile::tempdir().unwrap();
        let s = Store::open(d.path().join("profiles")).unwrap();
        let p = vpnst_profile::parse(TEXT).unwrap().profile;
        let e = s.add(" Office\n", &p).unwrap();
        assert_eq!((e.name.as_str(), e.servers.len()), ("Office", 1));
        s.rename(&e.id, "ការិយាល័យ").unwrap();
        s.set_favorite(&e.id, true).unwrap();
        let l = s.list().unwrap();
        assert!(l[0].favorite && l[0].name == "ការិយាល័យ");
        assert_eq!(vpnst_profile::parse(&s.text(&e.id).unwrap()).unwrap().profile, p);
        for f in fs::read_dir(d.path().join("profiles")).unwrap() {
            assert_eq!(f.unwrap().metadata().unwrap().permissions().mode() & 0o777, 0o600);
        }
        assert!(s.rename(&e.id, "  ").is_err());
        s.delete(&e.id).unwrap();
        assert!(s.list().unwrap().is_empty() && s.text(&e.id).is_err());
    }

    #[test]
    fn ids_are_not_paths() {
        let d = tempfile::tempdir().unwrap();
        let s = Store::open(d.path().to_path_buf()).unwrap();
        assert!(s.text("../../etc/passwd").is_err() && s.delete("index").is_err());
    }
}
