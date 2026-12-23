//! Parses untrusted `.ovpn` files into a validated form and writes a new
//! config from it. The original text is never handed to OpenVPN.

mod import;
mod parse;
mod rules;

pub use import::{import_file, ImportError, Imported, MAX_PROFILE_BYTES};
pub use parse::{parse, Parsed};
pub use rules::is_domain;

use serde::Serialize;

/// Something that was left out of the profile, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Notice {
    pub line: usize,
    pub directive: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProfileError {
    #[error("The profile is too large")]
    TooLarge,
    #[error("Line {line}: \"{directive}\" is not allowed: {reason}")]
    Forbidden { line: usize, directive: String, reason: &'static str },
    #[error("Line {line}: \"{directive}\" is not supported")]
    Unknown { line: usize, directive: String },
    #[error("Line {line}: \"{directive}\" has an invalid value")]
    InvalidValue { line: usize, directive: String },
    #[error("Line {line}: {reason}")]
    Syntax { line: usize, reason: &'static str },
    #[error("Line {line}: the \"{directive}\" file must be embedded in the profile")]
    ExternalFile { line: usize, directive: String },
    #[error("The profile has no \"{0}\" entry")]
    Missing(&'static str),
}

/// One allowed directive with checked arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Directive {
    pub name: String,
    pub args: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Item {
    Directive(Directive),
    /// `<connection>` block.
    Connection(Vec<Directive>),
    /// Embedded certificate or key material.
    Inline { tag: String, body: String },
}

/// A validated profile. It can only be built by [`parse`].
#[derive(Clone, PartialEq, Eq)]
pub struct Profile {
    pub(crate) items: Vec<Item>,
}

// Holds private keys, so never print the content.
impl std::fmt::Debug for Profile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Profile({} items)", self.items.len())
    }
}

impl Profile {
    fn directives(&self) -> impl Iterator<Item = &Directive> {
        self.items.iter().flat_map(|i| match i {
            Item::Directive(d) => std::slice::from_ref(d).iter(),
            Item::Connection(ds) => ds.iter(),
            Item::Inline { .. } => [].iter(),
        })
    }

    /// Host names or addresses of all servers, in order.
    pub fn servers(&self) -> Vec<&str> {
        self.directives()
            .filter(|d| d.name == "remote")
            .map(|d| d.args[0].as_str())
            .collect()
    }

    pub fn needs_password(&self) -> bool {
        self.directives().any(|d| d.name == "auth-user-pass")
    }

    /// Static challenge prompt text and whether the answer may be shown.
    pub fn static_challenge(&self) -> Option<(&str, bool)> {
        self.directives()
            .find(|d| d.name == "static-challenge")
            .map(|d| (d.args[0].as_str(), d.args[1] == "1"))
    }

    pub fn has_encrypted_key(&self) -> bool {
        self.items.iter().any(|i| {
            matches!(i, Item::Inline { tag, body } if tag == "key" && body.contains("ENCRYPTED"))
        })
    }

    /// Writes a fresh config. Every argument is quoted and escaped.
    pub fn render(&self) -> String {
        let mut out = String::new();
        for item in &self.items {
            match item {
                Item::Directive(d) => render_directive(&mut out, d),
                Item::Connection(ds) => {
                    out.push_str("<connection>\n");
                    ds.iter().for_each(|d| render_directive(&mut out, d));
                    out.push_str("</connection>\n");
                }
                Item::Inline { tag, body } => {
                    out.push_str(&format!("<{tag}>\n{body}</{tag}>\n"));
                }
            }
        }
        out
    }
}

fn render_directive(out: &mut String, d: &Directive) {
    out.push_str(&d.name);
    for a in &d.args {
        out.push_str(" \"");
        for c in a.chars() {
            if c == '"' || c == '\\' {
                out.push('\\');
            }
            out.push(c);
        }
        out.push('"');
    }
    out.push('\n');
}
