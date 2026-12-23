//! Removes secrets from log lines before they leave the helper.

use zeroize::Zeroizing;

const MASK: &str = "[removed]";
/// Everything after one of these markers, up to a comma or quote, is hidden.
const MARKERS: &[&str] = &[
    "auth-token-user ", "auth-token ", "Auth-Token:", "SESS_ID_", "CRV1:", "CRV1::", "SCRV1:",
    "password ", "username ", "passphrase ",
];

#[derive(Default)]
pub struct Redactor {
    secrets: Vec<Zeroizing<String>>,
}

impl Redactor {
    /// Hides this exact text from now on.
    pub fn add(&mut self, secret: &str) {
        // Very short values would blank out unrelated text.
        if secret.len() >= 4 && !self.secrets.iter().any(|s| s.as_str() == secret) {
            self.secrets.push(Zeroizing::new(secret.to_string()));
        }
    }

    pub fn clean(&self, line: &str) -> String {
        let mut out: String =
            line.chars().filter(|c| !c.is_control() || *c == '\t').take(2000).collect();
        for s in &self.secrets {
            out = out.replace(s.as_str(), MASK);
        }
        if out.contains("PRIVATE KEY") || out.contains("Static key") {
            return MASK.into();
        }
        for m in MARKERS {
            out = mask_after(&out, m);
        }
        out
    }
}

fn mask_after(line: &str, marker: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(i) = rest.find(marker) {
        let (head, tail) = rest.split_at(i + marker.len());
        out.push_str(head);
        // Commands look like: username "Auth" "value"
        let quoted = tail.starts_with('"');
        let whole = marker.contains("CRV1"); // Its fields contain commas.
        let end = if quoted || whole { tail.len() } else { tail.find([',', '\'']).unwrap_or(tail.len()) };
        // Plain prose such as "password entered" stays readable.
        let prose = marker.ends_with("word ") || marker.ends_with("name ") || marker.ends_with("phrase ");
        if prose && !quoted {
            out.push_str(&tail[..end]);
        } else {
            out.push_str(MASK);
        }
        rest = &tail[end..];
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hides_tokens_commands_and_known_secrets() {
        let mut r = Redactor::default();
        r.add("hunter2");
        for line in [
            "PUSH_REPLY,route 10.0.0.0,auth-token hunter99,ping 10",
            "MANAGEMENT: CMD 'username \"Auth\" \"hunter99\"'",
            "AUTH_FAILED,CRV1:R,E:hunter99x:Y3Ix:PIN",
            "value hunter2 here",
            "auth-token SESS_ID_AT_hunter99",
            "-----BEGIN PRIVATE KEY----- hunter99",
        ] {
            let out = r.clean(line);
            assert!(!out.contains("hunter2") && out.contains(MASK), "{out}");
            assert!(!out.contains("hunter99"), "{out}");
        }
    }

    #[test]
    fn challenge_state_is_fully_hidden() {
        let out = Redactor::default().clean("AUTH: Received control message: AUTH_FAILED,CRV1:R,E:Om01u7Fh:Y3Ix:PIN");
        assert!(!out.contains("Om01u7Fh"), "{out}");
    }

    #[test]
    fn keeps_useful_text() {
        let r = Redactor::default();
        for l in ["SUCCESS: 'Auth' password entered, but not yet verified", "TLS Error: TLS handshake failed"] {
            assert_eq!(r.clean(l), l);
        }
    }
}
