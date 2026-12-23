use crate::rules::{self, Rule};
use crate::{Directive, Item, Notice, Profile, ProfileError as E, MAX_PROFILE_BYTES};

#[derive(Debug)]
pub struct Parsed {
    pub profile: Profile,
    pub notices: Vec<Notice>,
}

/// Loads a file named by a directive. Arguments: line, directive, path.
pub(crate) type Loader<'a> = &'a mut dyn FnMut(usize, &str, &str) -> Result<String, E>;

/// Parses a profile whose certificates and keys are all embedded.
/// The helper uses this, so it never reads a file named by a profile.
pub fn parse(text: &str) -> Result<Parsed, E> {
    parse_with(text, &mut |line, directive, _| {
        Err(E::ExternalFile { line, directive: directive.into() })
    })
}

pub(crate) fn parse_with(text: &str, load: Loader) -> Result<Parsed, E> {
    if text.len() > MAX_PROFILE_BYTES {
        return Err(E::TooLarge);
    }
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let ignored = ignored_names(text);
    let mut items = Vec::new();
    let mut notices = Vec::new();
    let mut lines = text.lines().enumerate().map(|(i, l)| (i + 1, l));

    while let Some((line, raw)) = lines.next() {
        let trimmed = raw.trim();
        if let Some(tag) = open_tag(trimmed) {
            let mut body = Vec::new();
            let close = format!("</{tag}>");
            loop {
                match lines.next() {
                    Some((_, l)) if l.trim() == close => break,
                    Some((n, l)) => body.push((n, l)),
                    None => return Err(E::Syntax { line, reason: "a block is not closed" }),
                }
            }
            block(line, tag, &body, &ignored, &mut items, &mut notices)?;
            continue;
        }
        let Some((name, args)) = split_directive(line, raw)? else { continue };
        match directive(line, &name, args, &ignored, load)? {
            Outcome::Keep(item) => items.push(item),
            Outcome::Drop(n) => notices.push(n),
        }
    }

    let profile = Profile { items };
    if profile.servers().is_empty() {
        return Err(E::Missing("remote"));
    }
    let has = |n: &str| profile.items.iter().any(|i| matches!(i, Item::Directive(d) if d.name == n));
    let has_block = |t: &str| profile.items.iter().any(|i| matches!(i, Item::Inline { tag, .. } if tag == t));
    if !has("client") && !has("tls-client") {
        return Err(E::Missing("client"));
    }
    if !has("dev") {
        return Err(E::Missing("dev"));
    }
    if !has_block("ca") && !has_block("pkcs12") && !has_block("peer-fingerprint") {
        return Err(E::Missing("ca"));
    }
    if !["remote-cert-tls", "remote-cert-eku", "remote-cert-ku", "verify-x509-name"].iter().any(|n| has(n))
        && !has_block("peer-fingerprint")
    {
        notices.push(Notice {
            line: 0,
            directive: "remote-cert-tls".into(),
            reason: "the profile does not check that the server certificate belongs to a server; \
                     ask your VPN provider for an updated profile"
                .into(),
        });
    }
    Ok(Parsed { profile, notices })
}

fn block(
    line: usize,
    tag: &str,
    body: &[(usize, &str)],
    ignored: &[String],
    items: &mut Vec<Item>,
    notices: &mut Vec<Notice>,
) -> Result<(), E> {
    if tag == "connection" {
        let mut ds = Vec::new();
        for (n, raw) in body {
            let Some((name, args)) = split_directive(*n, raw)? else { continue };
            let known = matches!(rules::rule(&name), Some(Rule::Allow(_)));
            if known && !rules::CONNECTION.contains(&name.as_str()) {
                return Err(E::Unknown { line: *n, directive: name });
            }
            match directive(*n, &name, args, ignored, &mut |line, d, _| {
                Err(E::ExternalFile { line, directive: d.into() })
            })? {
                Outcome::Keep(Item::Directive(d)) => ds.push(d),
                Outcome::Keep(_) => return Err(E::Unknown { line: *n, directive: name }),
                Outcome::Drop(n) => notices.push(n),
            }
        }
        items.push(Item::Connection(ds));
        return Ok(());
    }
    if tag == "auth-user-pass" {
        // Never keep a password in the profile. The app asks for it instead.
        items.push(Item::Directive(Directive { name: tag.into(), args: vec![] }));
        notices.push(password_notice(line));
        return Ok(());
    }
    match rules::rule(tag) {
        Some(Rule::Material) => {
            let text: String = body.iter().map(|(_, l)| format!("{l}\n")).collect();
            items.push(inline(line, tag, &text)?);
            Ok(())
        }
        Some(Rule::Forbid(reason)) => Err(E::Forbidden { line, directive: tag.into(), reason }),
        _ => Err(E::Unknown { line, directive: tag.into() }),
    }
}

enum Outcome {
    Keep(Item),
    Drop(Notice),
}

fn directive(
    line: usize,
    name: &str,
    mut args: Vec<String>,
    ignored: &[String],
    load: Loader,
) -> Result<Outcome, E> {
    let keep = |name: &str, args| Outcome::Keep(Item::Directive(Directive { name: name.into(), args }));
    let drop = |reason: &str| {
        Outcome::Drop(Notice { line, directive: name.into(), reason: reason.into() })
    };
    let invalid = || E::InvalidValue { line, directive: name.into() };

    match name {
        "ignore-unknown-option" => return Ok(drop("it is not needed by VpnST")),
        // Removed from OpenVPN. This is the stricter modern equivalent.
        "ns-cert-type" if args == ["server"] => return Ok(keep("remote-cert-tls", args)),
        "ncp-ciphers" => return directive(line, "data-ciphers", args, ignored, load),
        "auth-user-pass" if !args.is_empty() => return Ok(keep(name, vec![])),
        "dev" if args.len() == 1 && args[0].starts_with("tap") => {
            return Err(E::Forbidden {
                line,
                directive: "dev tap".into(),
                reason: "macOS supports only \"tun\" VPN connections",
            })
        }
        "http-proxy" if args.len() == 3 && args[2] == "none" => args.truncate(2),
        _ => {}
    }

    match rules::rule(name) {
        Some(Rule::Allow(check)) => {
            if !check(&args) {
                return Err(invalid());
            }
            if name == "dev" {
                args = vec!["tun".into()]; // The system picks the device number.
            }
            Ok(keep(name, args))
        }
        Some(Rule::Material) => {
            let max = if name == "tls-auth" { 2 } else { 1 };
            if args.is_empty() || args.len() > max {
                return Err(invalid());
            }
            if args[0] == "[inline]" {
                // Old form: the data follows in a block of the same name.
                return match args.get(1) {
                    Some(d) => directive(line, "key-direction", vec![d.clone()], ignored, load),
                    None => Ok(drop("the embedded block is used")),
                };
            }
            if name == "peer-fingerprint" {
                return inline(line, name, &format!("{}\n", args[0])).map(Outcome::Keep);
            }
            let body = load(line, name, &args[0])?;
            inline(line, name, &body).map(Outcome::Keep)
        }
        Some(Rule::Drop(reason)) => Ok(drop(reason)),
        Some(Rule::Forbid(reason)) => Err(E::Forbidden { line, directive: name.into(), reason }),
        None if ignored.iter().any(|i| i == name) => Ok(drop("the profile marks it as optional")),
        None => Err(E::Unknown { line, directive: name.into() }),
    }
}

pub(crate) fn password_notice(line: usize) -> Notice {
    Notice {
        line,
        directive: "auth-user-pass".into(),
        reason: "the saved login was left out; VpnST asks for it when you connect".into(),
    }
}

/// Checks embedded data. It must not be able to close its own block or start
/// a new directive.
fn inline(line: usize, tag: &str, text: &str) -> Result<Item, E> {
    let bad = E::InvalidValue { line, directive: tag.into() };
    if text.len() > 512 * 1024 || text.trim().is_empty() {
        return Err(bad);
    }
    let mut body = String::with_capacity(text.len());
    for l in text.lines() {
        let l = l.trim_end();
        if l.trim_start().starts_with('<') || l.chars().any(|c| c.is_control() && c != '\t') {
            return Err(bad);
        }
        body.push_str(l);
        body.push('\n');
    }
    let marker = match tag {
        "ca" | "cert" | "extra-certs" => "-----BEGIN ",
        "key" => "PRIVATE KEY-----",
        "crl-verify" => "-----BEGIN X509 CRL-----",
        "tls-auth" | "tls-crypt" => "-----BEGIN OpenVPN Static key V1-----",
        "tls-crypt-v2" => "-----BEGIN OpenVPN tls-crypt-v2 client key-----",
        _ => "",
    };
    if !body.contains(marker) {
        return Err(bad);
    }
    let charset_ok = match tag {
        "pkcs12" => body.chars().all(|c| c.is_ascii_alphanumeric() || "+/=\n".contains(c)),
        "peer-fingerprint" => body.chars().all(|c| c.is_ascii_hexdigit() || ":\n ".contains(c)),
        _ => true,
    };
    if !charset_ok {
        return Err(bad);
    }
    Ok(Item::Inline { tag: tag.into(), body })
}

fn open_tag(s: &str) -> Option<&str> {
    let t = s.strip_prefix('<')?.strip_suffix('>')?;
    (!t.is_empty() && t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')).then_some(t)
}

fn ignored_names(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|l| split_directive(0, l).ok().flatten())
        .filter(|(n, _)| n == "ignore-unknown-option")
        .flat_map(|(_, a)| a)
        .collect()
}

fn split_directive(line: usize, raw: &str) -> Result<Option<(String, Vec<String>)>, E> {
    let mut words = split_words(line, raw)?;
    if words.is_empty() {
        return Ok(None);
    }
    let mut name = words.remove(0);
    if let Some(n) = name.strip_prefix("--") {
        name = n.to_string();
    }
    // "setenv opt X ..." means "X ..., but ignore it if unknown".
    if name == "setenv" && words.first().is_some_and(|w| w == "opt") && words.len() > 1 {
        let inner = words[1].clone();
        if rules::rule(&inner).is_some() {
            words.drain(..2);
            return Ok(Some((inner, words)));
        }
    }
    let ok = name.len() <= 64
        && !name.is_empty()
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if !ok {
        return Err(E::Syntax { line, reason: "this line is not a valid OpenVPN setting" });
    }
    Ok(Some((name, words)))
}

/// Splits a line the way OpenVPN does: quotes, backslash escapes and comments.
fn split_words(line: usize, raw: &str) -> Result<Vec<String>, E> {
    let syntax = |reason| Err(E::Syntax { line, reason });
    let mut words = Vec::new();
    let mut cur: Option<String> = None;
    let mut chars = raw.trim().chars();
    let mut quote: Option<char> = None;
    while let Some(c) = chars.next() {
        if c.is_control() && c != '\t' {
            return syntax("it contains a control character");
        }
        match (quote, c) {
            (Some('\''), '\'') | (Some('"'), '"') => quote = None,
            (Some('\''), _) => cur.get_or_insert_default().push(c),
            (_, '\\') => match chars.next() {
                Some(e @ ('\\' | '"' | ' ')) => cur.get_or_insert_default().push(e),
                _ => return syntax("it has an invalid backslash"),
            },
            (Some(_), _) => cur.get_or_insert_default().push(c),
            (None, '"' | '\'') => {
                quote = Some(c);
                cur.get_or_insert_default();
            }
            (None, '#' | ';') if cur.is_none() => break,
            (None, c) if c.is_whitespace() => words.extend(cur.take()),
            (None, c) => cur.get_or_insert_default().push(c),
        }
    }
    if quote.is_some() {
        return syntax("a quote is not closed");
    }
    words.extend(cur);
    if words.len() > 16 {
        return syntax("it has too many values");
    }
    Ok(words)
}
