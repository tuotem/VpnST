//! The directive allowlist. Anything not listed here is rejected.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub(crate) type Check = fn(&[String]) -> bool;

pub(crate) enum Rule {
    /// Kept. The function checks the arguments.
    Allow(Check),
    /// Certificate or key material: embedded, or a file read at import.
    Material,
    /// Harmless but not needed, or controlled by VpnST. Left out.
    Drop(&'static str),
    /// Dangerous. The import fails.
    Forbid(&'static str),
}

const SCRIPT: &str = "it runs a program on your computer";
const PLUGIN: &str = "it loads code from a file";
const WRITES: &str = "it writes to a file";
const MANAGED: &str = "VpnST controls this setting";
const SERVER: &str = "it is for VPN servers, not clients";
const READS: &str = "it reads other files or devices on your computer";
const WEAK: &str = "it is insecure and OpenVPN no longer supports it";

/// Directives allowed inside `<connection>`.
pub(crate) const CONNECTION: &[&str] = &[
    "remote", "proto", "port", "rport", "lport", "nobind", "float", "connect-retry",
    "connect-retry-max", "connect-timeout", "server-poll-timeout", "explicit-exit-notify",
    "tun-mtu", "mssfix", "fragment", "http-proxy", "socks-proxy",
];

pub(crate) fn rule(name: &str) -> Option<Rule> {
    use Rule::*;
    Some(match name {
        // Mode and transport
        "client" | "tls-client" | "pull" | "nobind" | "float" | "remote-random"
        | "remote-random-hostname" | "fast-io" | "auth-nocache" | "mute-replay-warnings"
        | "route-nopull" | "block-ipv6" | "disable-dco" | "allow-pull-fqdn" => Allow(none),
        "dev" => Allow(|a| one(a) && is_tun(&a[0])),
        "dev-type" => Allow(|a| one(a) && a[0] == "tun"),
        "topology" => Allow(|a| one(a) && matches!(&*a[0], "subnet" | "net30" | "p2p")),
        "proto" => Allow(|a| one(a) && is_proto(&a[0])),
        "proto-force" => Allow(|a| one(a) && matches!(&*a[0], "udp" | "tcp")),
        "port" | "rport" | "lport" => Allow(|a| one(a) && is_port(&a[0])),
        "remote" => Allow(|a| {
            (1..=3).contains(&a.len())
                && is_host(&a[0])
                && a.get(1).is_none_or(|p| is_port(p))
                && a.get(2).is_none_or(|p| is_proto(p))
        }),
        "http-proxy" | "socks-proxy" => {
            Allow(|a| (1..=2).contains(&a.len()) && is_host(&a[0]) && a.get(1).is_none_or(|p| is_port(p)))
        }
        "resolv-retry" => Allow(|a| one(a) && (a[0] == "infinite" || is_num(&a[0]))),

        // Timers and sizes
        "connect-timeout" | "server-poll-timeout" | "connect-retry-max" | "hand-window"
        | "tran-window" | "ping" | "ping-restart" | "ping-exit" | "tun-mtu" | "sndbuf" | "rcvbuf"
        | "route-metric" | "reneg-bytes" | "reneg-pkts" => Allow(|a| one(a) && is_num(&a[0])),
        "connect-retry" | "keepalive" | "reneg-sec" | "inactive" | "replay-window" => {
            Allow(|a| (1..=2).contains(&a.len()) && a.iter().all(|x| is_num(x)))
        }
        "explicit-exit-notify" => Allow(|a| a.len() <= 1 && a.iter().all(|x| is_num(x))),
        "route-delay" => Allow(|a| a.len() <= 2 && a.iter().all(|x| is_num(x))),
        "mssfix" | "fragment" => Allow(|a| {
            a.len() <= 2
                && a.first().is_none_or(|x| is_num(x))
                && a.get(1).is_none_or(|x| x == "mtu" || x == "fixed")
        }),

        // Cryptography
        "cipher" | "data-ciphers" | "data-ciphers-fallback" | "auth" | "tls-cipher"
        | "tls-ciphersuites" | "tls-groups" => Allow(|a| one(a) && is_word(&a[0], ":-_+!@=?")),
        "tls-version-min" => Allow(|a| {
            (1..=2).contains(&a.len())
                && is_tls_version(&a[0])
                && a.get(1).is_none_or(|x| x == "or-highest")
        }),
        "tls-version-max" => Allow(|a| one(a) && is_tls_version(&a[0])),
        "tls-cert-profile" => {
            Allow(|a| one(a) && matches!(&*a[0], "legacy" | "preferred" | "suiteb" | "insecure"))
        }
        "remote-cert-tls" => Allow(|a| one(a) && a[0] == "server"),
        "remote-cert-ku" => Allow(|a| !a.is_empty() && a.iter().all(|x| is_word(x, ""))),
        "remote-cert-eku" => Allow(|a| one(a) && is_text(&a[0])),
        "verify-x509-name" => Allow(|a| {
            (1..=2).contains(&a.len())
                && is_text(&a[0])
                && a.get(1).is_none_or(|x| matches!(&**x, "subject" | "name" | "name-prefix"))
        }),
        "key-direction" => Allow(|a| one(a) && matches!(&*a[0], "0" | "1")),
        "compress" => Allow(|a| {
            a.len() <= 1
                && a.iter()
                    .all(|x| matches!(&**x, "lz4" | "lz4-v2" | "lzo" | "stub" | "stub-v2" | "migrate"))
        }),
        "comp-lzo" => {
            Allow(|a| a.len() <= 1 && a.iter().all(|x| matches!(&**x, "yes" | "no" | "adaptive")))
        }
        "allow-compression" => Allow(|a| one(a) && matches!(&*a[0], "no" | "asym")),

        // Login. File arguments are handled by the parser.
        "auth-user-pass" => Allow(none),
        "static-challenge" => Allow(|a| {
            (2..=3).contains(&a.len())
                && is_text(&a[0])
                && matches!(&*a[1], "0" | "1")
                && a.get(2).is_none_or(|x| x == "scrv1" || x == "concat")
        }),

        // Addresses, routes and DNS
        "route" => Allow(|a| {
            (1..=4).contains(&a.len())
                && (is_v4(&a[0]) || is_host(&a[0]))
                && a.get(1).is_none_or(|x| x == "default" || is_v4(x))
                && a.get(2).is_none_or(|x| is_gateway(x))
                && a.get(3).is_none_or(|x| x == "default" || is_num(x))
        }),
        "route-ipv6" => Allow(|a| {
            (1..=3).contains(&a.len())
                && is_v6_net(&a[0])
                && a.get(1).is_none_or(|x| x == "default" || is_v6(x))
                && a.get(2).is_none_or(|x| x == "default" || is_num(x))
        }),
        "route-gateway" => Allow(|a| one(a) && (a[0] == "dhcp" || is_v4(&a[0]))),
        "redirect-gateway" | "redirect-private" => Allow(|a| {
            a.iter().all(|x| {
                matches!(
                    &**x,
                    "local" | "autolocal" | "def1" | "bypass-dhcp" | "bypass-dns" | "block-local"
                        | "ipv6" | "!ipv4"
                )
            })
        }),
        "ifconfig" => Allow(|a| a.len() == 2 && a.iter().all(|x| is_v4(x))),
        "ifconfig-ipv6" => Allow(|a| a.len() == 2 && is_v6_net(&a[0]) && is_v6(&a[1])),
        "dhcp-option" => Allow(|a| {
            a.len() == 2
                && match &*a[0] {
                    "DNS" => is_ip(&a[1]),
                    "DNS6" => is_v6(&a[1]),
                    "DOMAIN" | "ADAPTER_DOMAIN_SUFFIX" | "DOMAIN-SEARCH" | "DOMAIN-ROUTE" => is_domain(&a[1]),
                    _ => false,
                }
        }),
        "dns" => Allow(is_dns),
        "pull-filter" => Allow(|a| {
            a.len() == 2 && matches!(&*a[0], "accept" | "ignore" | "reject") && is_text(&a[1])
        }),

        // Embedded material
        "ca" | "cert" | "key" | "extra-certs" | "tls-auth" | "tls-crypt" | "tls-crypt-v2"
        | "pkcs12" | "crl-verify" | "peer-fingerprint" => Material,

        // Left out
        "user" | "group" | "nice" | "daemon" | "verb" | "mute" | "persist-key" | "persist-tun"
        | "suppress-timestamps" | "auth-retry" | "mlock" | "syslog" | "push-peer-info" | "askpass"
        | "resolv-conf" | "machine-readable-output" => Drop(MANAGED),
        "setenv" | "setenv-safe" => Drop("it is not needed by VpnST"),
        "block-outside-dns" | "register-dns" | "route-method" | "ip-win32" | "tap-sleep"
        | "windows-driver" | "service" | "dhcp-renew" | "dhcp-release" => {
            Drop("it is a Windows-only setting that VpnST handles itself")
        }
        "ncp-disable" | "tun-mtu-extra" | "link-mtu" | "comp-noadapt" | "max-routes" | "opt-verify" => {
            Drop("current OpenVPN versions no longer use it")
        }

        // Rejected
        "up" | "down" | "up-restart" | "down-pre" | "up-delay" | "route-up" | "route-pre-down"
        | "ipchange" | "tls-verify" | "auth-user-pass-verify" | "client-connect"
        | "client-disconnect" | "client-crresponse" | "learn-address" | "dns-updown"
        | "script-security" | "iproute" => Forbid(SCRIPT),
        "plugin" | "engine" | "providers" | "pkcs11-providers" => Forbid(PLUGIN),
        "log" | "log-append" | "status" | "status-version" | "writepid" | "replay-persist"
        | "ifconfig-pool-persist" | "genkey" | "tmp-dir" | "tls-export-cert" | "mktun" | "rmtun" => {
            Forbid(WRITES)
        }
        "config" | "cd" | "chroot" | "capath" | "dev-node" | "cryptoapicert" | "pkcs11-id"
        | "pkcs11-id-management" | "client-config-dir" | "setcon" => Forbid(READS),
        "server" | "server-ipv6" | "server-bridge" | "mode" | "tls-server" | "push" | "dh"
        | "client-to-client" | "duplicate-cn" | "local" | "multihome" | "port-share" => Forbid(SERVER),
        "secret" | "allow-deprecated-insecure-static-crypto" | "no-replay" | "no-iv" => Forbid(WEAK),
        n if n.starts_with("management") => Forbid(MANAGED),
        _ => return None,
    })
}

fn none(a: &[String]) -> bool {
    a.is_empty()
}
fn one(a: &[String]) -> bool {
    a.len() == 1
}
fn is_tun(s: &str) -> bool {
    s.strip_prefix("tun").is_some_and(|n| n.len() <= 3 && n.bytes().all(|b| b.is_ascii_digit()))
}
fn is_proto(s: &str) -> bool {
    matches!(
        s,
        "udp" | "udp4" | "udp6" | "tcp" | "tcp4" | "tcp6" | "tcp-client" | "tcp4-client" | "tcp6-client"
    )
}
fn is_port(s: &str) -> bool {
    s.parse::<u16>().is_ok_and(|p| p > 0)
}
fn is_num(s: &str) -> bool {
    (1..=10).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit())
}
fn is_word(s: &str, extra: &str) -> bool {
    (1..=1024).contains(&s.len()) && s.chars().all(|c| c.is_ascii_alphanumeric() || extra.contains(c))
}
fn is_text(s: &str) -> bool {
    (1..=255).contains(&s.len()) && !s.chars().any(char::is_control)
}
fn is_tls_version(s: &str) -> bool {
    matches!(s, "1.0" | "1.1" | "1.2" | "1.3")
}
fn is_v4(s: &str) -> bool {
    s.parse::<Ipv4Addr>().is_ok()
}
fn is_v6(s: &str) -> bool {
    s.parse::<Ipv6Addr>().is_ok()
}
fn is_ip(s: &str) -> bool {
    s.parse::<IpAddr>().is_ok()
}
fn is_v6_net(s: &str) -> bool {
    let (addr, bits) = s.split_once('/').unwrap_or((s, "128"));
    is_v6(addr) && bits.parse::<u8>().is_ok_and(|b| b <= 128)
}
fn is_gateway(s: &str) -> bool {
    matches!(s, "default" | "vpn_gateway" | "net_gateway" | "remote_host") || is_v4(s)
}

/// A DNS name. Shared with the DNS hook, which checks pushed values.
pub fn is_domain(s: &str) -> bool {
    let s = s.strip_suffix('.').unwrap_or(s);
    (1..=253).contains(&s.len())
        && s.split('.').all(|l| {
            (1..=63).contains(&l.len())
                && !l.starts_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}
fn is_host(s: &str) -> bool {
    is_ip(s) || is_domain(s)
}

fn is_dns(a: &[String]) -> bool {
    let a: Vec<&str> = a.iter().map(String::as_str).collect();
    match a.as_slice() {
        ["search-domains", d @ ..] => !d.is_empty() && d.iter().all(|x| is_domain(x)),
        ["server", n, kind, v @ ..] if n.parse::<i8>().is_ok() && !v.is_empty() => match *kind {
            "address" => v.iter().all(|x| {
                is_ip(x)
                    || x.parse::<std::net::SocketAddr>().is_ok()
                    || x.strip_prefix('[').and_then(|x| x.strip_suffix(']')).is_some_and(is_v6)
            }),
            "resolve-domains" => v.iter().all(|x| is_domain(x)),
            "dnssec" => matches!(v, ["yes" | "no" | "optional"]),
            "transport" => matches!(v, ["DoH" | "DoT" | "plain"]),
            "sni" => v.len() == 1 && is_domain(v[0]),
            _ => false,
        },
        _ => false,
    }
}
