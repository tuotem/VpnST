//! The privileged helper. It assumes that the app may be compromised, so it
//! checks every request itself and only ever starts one pinned program.

pub mod dns;
pub mod engine;
pub mod journal;
pub mod paths;
pub mod service;

pub(crate) fn note(text: impl std::fmt::Display) {
    eprintln!("vpnst-helper: {text}");
}
