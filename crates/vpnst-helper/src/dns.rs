//! Applies and restores DNS settings through the macOS dynamic store.
//! These changes never touch the saved network preferences, and a reboot
//! clears them.

use crate::journal::{DnsChange, Journal};
use crate::note;
use plist::{Dictionary, Value};
use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use vpnst_profile::is_domain;

const SPLIT_KEY: &str = "State:/Network/Service/com.vpnst.vpn/DNS";

/// Access to the system's network settings. Replaced by a fake in tests.
pub trait Store: Send + Sync {
    fn get(&self, key: &str) -> Option<Value>;
    fn set(&self, key: &str, value: &Value) -> bool;
    fn remove(&self, key: &str) -> bool;
    fn flush(&self) {}
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsConfig {
    pub servers: Vec<IpAddr>,
    /// Empty: use the VPN's DNS for everything.
    pub match_domains: Vec<String>,
    pub search_domains: Vec<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum HookMessage {
    Up(DnsConfig),
    Down,
}

/// Reads the `key=value` lines sent by the DNS hook. The values come from the
/// VPN server, so all of them are checked.
pub fn parse_hook(text: &str) -> Result<HookMessage, &'static str> {
    let vars: HashMap<&str, &str> = text.lines().filter_map(|l| l.split_once('=')).collect();
    match vars.get("script_type") {
        Some(&"dns-down") => return Ok(HookMessage::Down),
        Some(&"dns-up") => {}
        _ => return Err("the DNS message has no type"),
    }
    let list = |prefix: &str| -> Vec<&str> {
        (1..=64).map_while(|i| vars.get(format!("{prefix}{i}").as_str()).copied()).collect()
    };
    let domains = |prefix: &str| -> Result<Vec<String>, &'static str> {
        let mut out: Vec<String> = Vec::new();
        for d in list(prefix) {
            if !is_domain(d) {
                return Err("the server sent an invalid DNS domain");
            }
            if !out.iter().any(|o| o == d) {
                out.push(d.to_string());
            }
        }
        Ok(out)
    };
    for n in 1..=16 {
        let addresses = list(&format!("dns_server_{n}_address_"));
        if addresses.is_empty() {
            break;
        }
        let var = |name: &str| vars.get(format!("dns_server_{n}_{name}").as_str()).copied();
        // macOS cannot apply these from here, so try the next server profile.
        let plain = var("transport").is_none_or(|t| t == "plain")
            && var("dnssec").is_none_or(|d| d != "yes")
            && (1..=addresses.len()).all(|i| var(&format!("port_{i}")).is_none_or(|p| p == "53"));
        if !plain {
            continue;
        }
        let servers = addresses
            .iter()
            .map(|a| a.parse())
            .collect::<Result<Vec<IpAddr>, _>>()
            .map_err(|_| "the server sent an invalid DNS address")?;
        return Ok(HookMessage::Up(DnsConfig {
            servers,
            match_domains: domains(&format!("dns_server_{n}_resolve_domain_"))?,
            search_domains: domains("dns_search_domain_")?,
        }));
    }
    Err("the server sent no DNS setting that macOS supports")
}

pub struct DnsManager {
    store: Box<dyn Store>,
    journal: Arc<Journal>,
    active: Mutex<Option<DnsConfig>>,
}

impl DnsManager {
    pub fn new(store: Box<dyn Store>, journal: Arc<Journal>) -> Self {
        Self { store, journal, active: Mutex::new(None) }
    }

    pub fn apply(&self, config: DnsConfig) -> io::Result<()> {
        let mut active = self.active.lock().unwrap_or_else(|e| e.into_inner());
        self.undo()?;
        let result = self.set(&config);
        if result.is_err() {
            let _ = self.undo();
            *active = None;
        } else {
            *active = Some(config);
        }
        self.store.flush();
        result
    }

    pub fn restore(&self) -> io::Result<()> {
        let mut active = self.active.lock().unwrap_or_else(|e| e.into_inner());
        *active = None;
        if self.journal.get().dns.is_empty() {
            return Ok(());
        }
        let r = self.undo();
        self.store.flush();
        r
    }

    /// Re-applies the settings if the network changed, for example after
    /// moving from Wi-Fi to Ethernet or if another program replaced them.
    pub fn refresh(&self) -> io::Result<()> {
        let active = self.active.lock().unwrap_or_else(|e| e.into_inner());
        let Some(config) = active.as_ref() else { return Ok(()) };
        let Some(key) = self.target_key(config) else { return Ok(()) };
        if self.store.get(&key).is_some_and(|v| servers_of(&v) == strings(&config.servers)) {
            return Ok(());
        }
        note("the network changed; applying the VPN's DNS again");
        self.undo()?;
        let r = self.set(config);
        self.store.flush();
        r
    }

    fn target_key(&self, c: &DnsConfig) -> Option<String> {
        if c.match_domains.is_empty() { self.primary_key() } else { Some(SPLIT_KEY.into()) }
    }

    fn primary_key(&self) -> Option<String> {
        ["IPv4", "IPv6"].iter().find_map(|v| {
            let global = self.store.get(&format!("State:/Network/Global/{v}"))?;
            let id = global.as_dictionary()?.get("PrimaryService")?.as_string()?.to_string();
            let ok = !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b));
            ok.then(|| format!("Setup:/Network/Service/{id}/DNS"))
        })
    }

    fn set(&self, c: &DnsConfig) -> io::Result<()> {
        let key = self
            .target_key(c)
            .ok_or_else(|| io::Error::other("no active network connection was found"))?;
        let mut d = Dictionary::new();
        d.insert("ServerAddresses".into(), array(strings(&c.servers)));
        if c.match_domains.is_empty() {
            d.insert("SearchDomains".into(), array(c.search_domains.clone()));
            d.insert("SearchOrder".into(), Value::Integer(5000.into()));
        } else {
            // Search domains are also match domains here, so short names work.
            let mut m = c.match_domains.clone();
            m.extend(c.search_domains.iter().filter(|s| !c.match_domains.contains(s)).cloned());
            d.insert("SupplementalMatchDomains".into(), array(m));
            let no_search = c.search_domains.is_empty() as i64;
            d.insert("SupplementalMatchDomainsNoSearch".into(), Value::Integer(no_search.into()));
        }
        let original = self.store.get(&key);
        let change = DnsChange { key: key.clone(), original, servers: strings(&c.servers) };
        self.journal.update(|j| j.dns.push(change))?;
        if self.store.set(&key, &Value::Dictionary(d)) {
            Ok(())
        } else {
            Err(io::Error::other("macOS did not accept the DNS settings"))
        }
    }

    fn undo(&self) -> io::Result<()> {
        for change in self.journal.get().dns.iter().rev() {
            // If the servers are no longer ours, something newer replaced
            // them. An old backup must not overwrite that.
            let ours = self.store.get(&change.key).is_some_and(|v| servers_of(&v) == change.servers);
            if ours {
                let ok = match &change.original {
                    Some(v) => self.store.set(&change.key, v),
                    None => self.store.remove(&change.key),
                };
                if !ok {
                    return Err(io::Error::other("macOS did not restore the DNS settings"));
                }
            }
            self.journal.update(|j| j.dns.retain(|d| d != change))?;
        }
        Ok(())
    }
}

fn strings(ips: &[IpAddr]) -> Vec<String> {
    ips.iter().map(IpAddr::to_string).collect()
}
fn array(v: Vec<String>) -> Value {
    Value::Array(v.into_iter().map(Value::String).collect())
}
fn servers_of(v: &Value) -> Vec<String> {
    v.as_dictionary()
        .and_then(|d| d.get("ServerAddresses"))
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(|x| x.as_string().map(String::from)).collect())
        .unwrap_or_default()
}

#[cfg(target_os = "macos")]
pub struct SystemStore;

#[cfg(target_os = "macos")]
mod system {
    use super::*;
    use core_foundation::data::CFData;
    use core_foundation::dictionary::CFDictionary;
    use core_foundation::propertylist::{
        create_data, create_with_data, kCFPropertyListBinaryFormat_v1_0, kCFPropertyListImmutable,
        CFPropertyList,
    };
    use core_foundation::string::CFString;
    use std::process::{Command, Stdio};
    use system_configuration::dynamic_store::{SCDynamicStore, SCDynamicStoreBuilder};

    fn open() -> SCDynamicStore {
        SCDynamicStoreBuilder::new("com.vpnst.helper").build()
    }

    impl Store for SystemStore {
        fn get(&self, key: &str) -> Option<Value> {
            let v = open().get(CFString::new(key))?;
            let data = create_data(v.as_concrete_TypeRef(), kCFPropertyListBinaryFormat_v1_0).ok()?;
            Value::from_reader(io::Cursor::new(data.bytes())).ok()
        }
        fn set(&self, key: &str, value: &Value) -> bool {
            let mut bytes = Vec::new();
            if value.to_writer_binary(&mut bytes).is_err() {
                return false;
            }
            let data = CFData::from_buffer(&bytes);
            let Ok((raw, _)) = create_with_data(data, kCFPropertyListImmutable) else { return false };
            // SAFETY: create_with_data returns an object that we now own.
            let list = unsafe { CFPropertyList::wrap_under_create_rule(raw) };
            list.downcast_into::<CFDictionary>()
                .is_some_and(|d| open().set(CFString::new(key), d))
        }
        fn remove(&self, key: &str) -> bool {
            open().remove(CFString::new(key))
        }
        fn flush(&self) {
            for (program, args) in [
                ("/usr/bin/dscacheutil", &["-flushcache"][..]),
                ("/usr/bin/killall", &["-HUP", "mDNSResponder"][..]),
            ] {
                let _ = Command::new(program)
                    .args(args)
                    .env_clear()
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[derive(Default, Clone)]
    struct Fake(Arc<Mutex<BTreeMap<String, Value>>>);
    impl Store for Fake {
        fn get(&self, k: &str) -> Option<Value> {
            self.0.lock().unwrap().get(k).cloned()
        }
        fn set(&self, k: &str, v: &Value) -> bool {
            self.0.lock().unwrap().insert(k.into(), v.clone());
            true
        }
        fn remove(&self, k: &str) -> bool {
            self.0.lock().unwrap().remove(k).is_some()
        }
    }

    fn dns(servers: &[&str]) -> Value {
        let mut d = Dictionary::new();
        d.insert("ServerAddresses".into(), array(servers.iter().map(|s| s.to_string()).collect()));
        Value::Dictionary(d)
    }
    fn primary(f: &Fake, id: &str) {
        let mut d = Dictionary::new();
        d.insert("PrimaryService".into(), Value::String(id.into()));
        f.set("State:/Network/Global/IPv4", &Value::Dictionary(d));
    }
    fn full() -> DnsConfig {
        DnsConfig { servers: vec!["10.8.0.1".parse().unwrap()], match_domains: vec![], search_domains: vec![] }
    }
    fn setup() -> (Fake, tempfile::TempDir) {
        let f = Fake::default();
        primary(&f, "WIFI");
        f.set("Setup:/Network/Service/WIFI/DNS", &dns(&["1.1.1.1"]));
        (f, tempfile::tempdir().unwrap())
    }
    fn manager(f: &Fake, dir: &tempfile::TempDir) -> DnsManager {
        DnsManager::new(Box::new(f.clone()), Arc::new(Journal::open(dir.path().join("j"))))
    }

    #[test]
    fn applies_and_restores() {
        let (f, dir) = setup();
        let before = f.0.lock().unwrap().clone();
        let m = manager(&f, &dir);
        m.apply(full()).unwrap();
        m.apply(full()).unwrap(); // Again, as after a reconnect.
        assert_eq!(servers_of(&f.get("Setup:/Network/Service/WIFI/DNS").unwrap()), ["10.8.0.1"]);
        m.restore().unwrap();
        assert_eq!(*f.0.lock().unwrap(), before);
        assert!(!dir.path().join("j").exists());
    }

    #[test]
    fn restores_after_a_helper_crash() {
        let (f, dir) = setup();
        let before = f.0.lock().unwrap().clone();
        manager(&f, &dir).apply(full()).unwrap(); // Dropped without restoring.
        assert_ne!(*f.0.lock().unwrap(), before);
        manager(&f, &dir).restore().unwrap();
        assert_eq!(*f.0.lock().unwrap(), before);
    }

    #[test]
    fn follows_a_network_switch() {
        let (f, dir) = setup();
        let m = manager(&f, &dir);
        m.apply(full()).unwrap();
        primary(&f, "ETH");
        m.refresh().unwrap();
        assert_eq!(servers_of(&f.get("Setup:/Network/Service/WIFI/DNS").unwrap()), ["1.1.1.1"]);
        assert_eq!(servers_of(&f.get("Setup:/Network/Service/ETH/DNS").unwrap()), ["10.8.0.1"]);
        m.restore().unwrap();
        assert!(f.get("Setup:/Network/Service/ETH/DNS").is_none());
    }

    #[test]
    fn keeps_newer_user_settings() {
        let (f, dir) = setup();
        let m = manager(&f, &dir);
        m.apply(full()).unwrap();
        f.set("Setup:/Network/Service/WIFI/DNS", &dns(&["9.9.9.9"]));
        m.restore().unwrap();
        assert_eq!(servers_of(&f.get("Setup:/Network/Service/WIFI/DNS").unwrap()), ["9.9.9.9"]);
    }

    #[test]
    fn split_dns_leaves_the_main_dns_alone() {
        let (f, dir) = setup();
        let m = manager(&f, &dir);
        m.apply(DnsConfig { match_domains: vec!["corp.example".into()], ..full() }).unwrap();
        assert_eq!(servers_of(&f.get("Setup:/Network/Service/WIFI/DNS").unwrap()), ["1.1.1.1"]);
        assert!(f.get(SPLIT_KEY).is_some());
        m.restore().unwrap();
        assert!(f.get(SPLIT_KEY).is_none());
    }

    #[test]
    fn hook_messages_are_checked() {
        let up = |s: &str| parse_hook(&format!("script_type=dns-up\n{s}"));
        let HookMessage::Up(c) = up("dns_server_1_address_1=10.8.0.1\ndns_server_1_address_2=fd00::1\ndns_search_domain_1=corp.example").unwrap() else { panic!() };
        assert_eq!((c.servers.len(), c.search_domains.len()), (2, 1));
        // An unsupported first entry is skipped.
        let HookMessage::Up(c) = up("dns_server_1_address_1=1.1.1.1\ndns_server_1_transport=DoH\ndns_server_2_address_1=10.8.0.2").unwrap() else { panic!() };
        assert_eq!(c.servers, ["10.8.0.2".parse::<IpAddr>().unwrap()]);
        assert_eq!(parse_hook("script_type=dns-down"), Ok(HookMessage::Down));
        for bad in ["", "dns_server_1_address_1=x", "dns_server_1_address_1=1.1.1.1\ndns_search_domain_1=a b"] {
            assert!(up(bad).is_err());
        }
        assert!(parse_hook("dns_server_1_address_1=1.1.1.1").is_err());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn reads_the_real_system_store() {
        // Read-only: proves that the conversion from the system works.
        let v = SystemStore.get("Setup:/System").or_else(|| SystemStore.get("State:/Network/Interface"));
        assert!(v.is_some_and(|v| v.as_dictionary().is_some()));
    }
}
