//! Pieces the keyko CLI and key server share: names, the HTTP API, globs and age keys.

use std::collections::BTreeMap;

use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};

/// The app capability the server reads from `Tailscale-App-Capabilities` unless configured.
pub const DEFAULT_CAPABILITY: &str = "github.com/pokedotdev/keyko/cap/keyko";

// keyko was called tierkey up to 0.3. Its environment variables, capability, key file and invite
// codes keep working under the old name; drop these once 0.3 users have moved.

/// The capability's name in tierkey. A server on the default capability reads grants of both.
pub const OLD_CAPABILITY: &str = "github.com/pokedotdev/tierkey/cap/tierkey";

/// Copies each `TIERKEY_*` variable to its `KEYKO_*` name, unless that one is set, and returns the
/// `(old, new)` names it copied, to warn about.
///
/// # Safety
///
/// Call it before any other thread exists, as [`std::env::set_var`] requires.
pub unsafe fn adopt_old_env_names() -> Vec<(String, String)> {
    let mut adopted = Vec::new();
    for (name, value) in std::env::vars_os() {
        let Some(rest) = name.to_str().and_then(|n| n.strip_prefix("TIERKEY_")) else {
            continue;
        };
        let new = format!("KEYKO_{rest}");
        if std::env::var_os(&new).is_none() {
            // SAFETY: the caller guarantees no other thread exists.
            unsafe { std::env::set_var(&new, value) };
            adopted.push((name.to_string_lossy().into_owned(), new));
        }
    }
    adopted
}

/// Default level coding agents are limited to when `[agents].levels` is not configured.
pub const AGENT_LEVEL: &str = "dev";

/// Project and level names: lowercase letters and digits in dash-separated words.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.split('-').all(|word| {
            !word.is_empty()
                && word
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        })
}

/// The server's environment variable that holds a level's private key:
/// `KEYKO_KEY__<PROJECT>__<LEVEL>`, uppercase, dashes as underscores. Valid names never hold
/// two dashes in a row, so `__` always separates the parts.
pub fn key_env_var(project: &str, level: &str) -> String {
    let part = |s: &str| s.to_ascii_uppercase().replace('-', "_");
    format!("KEYKO_KEY__{}__{}", part(project), part(level))
}

/// Reverses [`key_env_var`].
pub fn parse_key_env_var(var: &str) -> Option<(String, String)> {
    let rest = var.strip_prefix("KEYKO_KEY__")?;
    let (project, level) = rest.split_once("__")?;
    let part = |s: &str| s.to_ascii_lowercase().replace('_', "-");
    let (project, level) = (part(project), part(level));
    (valid_name(&project) && valid_name(&level)).then_some((project, level))
}

/// `GET /v1/keys/<project>?levels=a,b`: the requested level keys the caller may have.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KeysResponse {
    pub project: String,
    pub login: String,
    /// Level name to its age private key (`AGE-SECRET-KEY-PQ-1...`, or legacy `AGE-SECRET-KEY-1...`).
    pub keys: BTreeMap<String, String>,
}

/// `GET /v1/access/<project>`: which levels the caller may fetch, without any key.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccessResponse {
    pub project: String,
    pub login: String,
    pub levels: Vec<String>,
}

/// An error body: `{"error": "..."}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorResponse {
    pub error: String,
}

/// Shell-style glob, as bash's `[[ $text == $pattern ]]`: `*` matches any run of characters,
/// slashes included, `?` one character, `[a-z]` / `[!a-z]` a class, `\x` a literal `x`.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    glob_at(&p, &t)
}

fn glob_at(p: &[char], t: &[char]) -> bool {
    let (mut pi, mut ti) = (0, 0);
    // Where to resume after the last `*`: (pattern index after it, text index it matched up to).
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        if pi < p.len() {
            match p[pi] {
                '*' => {
                    star = Some((pi + 1, ti));
                    pi += 1;
                    continue;
                }
                '?' => {
                    pi += 1;
                    ti += 1;
                    continue;
                }
                '[' => {
                    if let Some((matched, len)) = class(&p[pi..], t[ti])
                        && matched
                    {
                        pi += len;
                        ti += 1;
                        continue;
                    } else if class(&p[pi..], t[ti]).is_none() && t[ti] == '[' {
                        pi += 1;
                        ti += 1;
                        continue;
                    }
                }
                '\\' if pi + 1 < p.len() => {
                    if p[pi + 1] == t[ti] {
                        pi += 2;
                        ti += 1;
                        continue;
                    }
                }
                c if c == t[ti] => {
                    pi += 1;
                    ti += 1;
                    continue;
                }
                _ => {}
            }
        }
        match star {
            Some((sp, st)) => {
                pi = sp;
                ti = st + 1;
                star = Some((sp, st + 1));
            }
            None => return false,
        }
    }
    p[pi..].iter().all(|&c| c == '*')
}

/// Matches `c` against the class at the start of `p` (which begins with `[`). Returns whether it
/// matched and the class's length, or None when `p` holds no closed class.
fn class(p: &[char], c: char) -> Option<(bool, usize)> {
    let mut i = 1;
    let negate = matches!(p.get(i), Some('!' | '^'));
    if negate {
        i += 1;
    }
    let mut matched = false;
    let mut first = true;
    while i < p.len() {
        if p[i] == ']' && !first {
            return Some((matched != negate, i + 1));
        }
        first = false;
        let lo = p[i];
        if i + 2 < p.len() && p[i + 1] == '-' && p[i + 2] != ']' {
            if lo <= c && c <= p[i + 2] {
                matched = true;
            }
            i += 3;
        } else {
            if lo == c {
                matched = true;
            }
            i += 1;
        }
    }
    None
}

/// The same glob as an anchored regex, for `path_regex` in a generated `.sops.yaml`.
pub fn glob_to_regex(pattern: &str) -> String {
    let p: Vec<char> = pattern.chars().collect();
    let mut out = String::from("^");
    let mut i = 0;
    while i < p.len() {
        match p[i] {
            '*' => out.push_str(".*"),
            '?' => out.push('.'),
            '[' => match class(&p[i..], '\0') {
                Some((_, len)) => {
                    let inner: String = p[i + 1..i + len - 1].iter().collect();
                    let inner = match inner.strip_prefix('!') {
                        Some(rest) => format!("^{rest}"),
                        None => inner,
                    };
                    out.push('[');
                    out.push_str(&inner.replace('\\', "\\\\"));
                    out.push(']');
                    i += len;
                    continue;
                }
                None => out.push_str("\\["),
            },
            '\\' if i + 1 < p.len() => {
                i += 1;
                push_literal(&mut out, p[i]);
            }
            c => push_literal(&mut out, c),
        }
        i += 1;
    }
    out.push('$');
    out
}

fn push_literal(out: &mut String, c: char) {
    if ".+()|{}^$[]\\".contains(c) {
        out.push('\\');
    }
    out.push(c);
}

/// A new age hybrid post-quantum key pair (`mlkem768x25519`: private `AGE-SECRET-KEY-PQ-1...`,
/// public `age1pq1...`).
pub fn generate_key() -> (zeroize::Zeroizing<String>, String) {
    let identity = age::pq::Identity::generate();
    let public = identity.to_public().to_string();
    (
        zeroize::Zeroizing::new(identity.to_string().expose_secret().to_string()),
        public,
    )
}

/// The public key of an age private key (post-quantum `AGE-SECRET-KEY-PQ-1...` or legacy X25519
/// `AGE-SECRET-KEY-1...`).
pub fn public_key_of(private: &str) -> Option<String> {
    let trimmed = private.trim();
    if let Ok(identity) = trimmed.parse::<age::pq::Identity>() {
        return Some(identity.to_public().to_string());
    }
    trimmed
        .parse::<age::x25519::Identity>()
        .ok()
        .map(|i| i.to_public().to_string())
}

/// Whether a string is a post-quantum hybrid age public key (`age1pq1...`).
pub fn is_pq_public_key(key: &str) -> bool {
    key.parse::<age::pq::Recipient>().is_ok()
}

/// Whether a string is a legacy X25519 age public key (`age1...`).
#[allow(deprecated)] // Kept intentionally for backwards compatibility with legacy keys.
pub fn is_legacy_public_key(key: &str) -> bool {
    key.parse::<age::x25519::Recipient>().is_ok()
}

/// Whether a string is a supported age public key (post-quantum hybrid or legacy X25519).
pub fn is_public_key(key: &str) -> bool {
    is_pq_public_key(key) || is_legacy_public_key(key)
}

/// A compact representation of long public keys (such as `age1pq1...`) for terminal output.
pub fn short_public_key(key: &str) -> String {
    if key.len() <= 68 || !key.is_ascii() {
        return key.to_string();
    }
    format!("{}...{}", &key[..16], &key[key.len() - 8..])
}

/// Header of an ASCII-armored age-encrypted file (e.g. a locked key file).
pub const ARMOR_HEADER: &str = "-----BEGIN AGE ENCRYPTED FILE-----";

/// Whether text is an ASCII-armored age-encrypted file.
pub fn is_encrypted_key_file(text: &str) -> bool {
    text.trim_start().starts_with(ARMOR_HEADER)
}

/// Encrypts `plaintext` with a user passphrase using age scrypt and ASCII armor.
pub fn encrypt_passphrase(plaintext: &str, passphrase: &str) -> Result<String, String> {
    use std::io::Write;
    let encryptor =
        age::Encryptor::with_user_passphrase(secrecy::SecretString::from(passphrase.to_owned()));
    let mut out = Vec::new();
    let armor = age::armor::ArmoredWriter::wrap_output(&mut out, age::armor::Format::AsciiArmor)
        .map_err(|e| format!("cannot initialize armored writer: {e}"))?;
    let mut writer = encryptor
        .wrap_output(armor)
        .map_err(|e| format!("cannot encrypt key file: {e}"))?;
    writer
        .write_all(plaintext.as_bytes())
        .map_err(|e| format!("cannot write encrypted key file: {e}"))?;
    let armor = writer
        .finish()
        .map_err(|e| format!("cannot finish encrypted key file: {e}"))?;
    armor
        .finish()
        .map_err(|e| format!("cannot finish armored key file: {e}"))?;
    String::from_utf8(out).map_err(|_| "armored output is not UTF-8".to_string())
}

/// Decrypts an ASCII-armored passphrase-encrypted age file.
pub fn decrypt_passphrase(
    armored: &str,
    passphrase: &str,
) -> Result<zeroize::Zeroizing<String>, String> {
    use std::io::Read;
    let reader = age::armor::ArmoredReader::new(armored.as_bytes());
    let decryptor =
        age::Decryptor::new(reader).map_err(|e| format!("cannot read encrypted key file: {e}"))?;
    let identity = age::scrypt::Identity::new(secrecy::SecretString::from(passphrase.to_owned()));
    let mut stream = decryptor
        .decrypt(std::iter::once(&identity as &dyn age::Identity))
        .map_err(|e| format!("cannot decrypt key file (wrong passphrase?): {e}"))?;
    let mut plain = zeroize::Zeroizing::new(Vec::new());
    stream
        .read_to_end(&mut plain)
        .map_err(|e| format!("cannot read decrypted key file: {e}"))?;
    match String::from_utf8(std::mem::take(&mut *plain)) {
        Ok(s) => Ok(zeroize::Zeroizing::new(s)),
        Err(e) => {
            let mut bad = e.into_bytes();
            zeroize::Zeroize::zeroize(&mut bad);
            Err("decrypted key file is not UTF-8".to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        for ok in ["dev", "myapp", "pages-preview", "a1"] {
            assert!(valid_name(ok), "{ok}");
        }
        for bad in ["", "Dev", "a--b", "-a", "a-", "a_b", "a/b", "a.b"] {
            assert!(!valid_name(bad), "{bad}");
        }
    }

    #[test]
    fn env_vars_round_trip() {
        assert_eq!(
            key_env_var("mine-utils", "dev"),
            "KEYKO_KEY__MINE_UTILS__DEV"
        );
        assert_eq!(
            parse_key_env_var("KEYKO_KEY__MINE_UTILS__DEV"),
            Some(("mine-utils".into(), "dev".into()))
        );
        assert_eq!(parse_key_env_var("KEYKO_KEY__X"), None);
        assert_eq!(parse_key_env_var("OTHER"), None);
    }

    #[test]
    fn globs_behave_like_bash() {
        let cases = [
            ("main", "main", true),
            ("main", "mainx", false),
            ("bs/*", "bs/boss-fight", true),
            ("bs/*", "bs/a/b", true),
            ("bs/*", "bs", false),
            ("release-*", "release-1.2", true),
            ("*", "", true),
            ("*", "anything/at/all", true),
            ("a?c", "abc", true),
            ("a?c", "ac", false),
            ("[ab]x", "bx", true),
            ("[!ab]x", "bx", false),
            ("[a-c]*", "cat", true),
            ("*.env", "production/api.env", true),
            ("production/*.env", "production/api.env", true),
            ("production/*.env", "beta/pages.env", false),
            ("\\*", "*", true),
            ("\\*", "a", false),
            ("*a*b", "xxaxxb", true),
            ("*a*b", "xxaxxbc", false),
        ];
        for (pattern, text, want) in cases {
            assert_eq!(glob_match(pattern, text), want, "{pattern} vs {text}");
        }
    }

    #[test]
    fn globs_become_regexes() {
        assert_eq!(glob_to_regex("dev.env"), "^dev\\.env$");
        assert_eq!(glob_to_regex("production/*.env"), "^production/.*\\.env$");
        assert_eq!(glob_to_regex("[!a]?"), "^[^a].$");
    }

    #[test]
    #[allow(deprecated)] // Generates a legacy X25519 key to verify backwards compatibility.
    fn keys() {
        let (private, public) = generate_key();
        assert!(private.starts_with("AGE-SECRET-KEY-PQ-1"));
        assert!(public.starts_with("age1pq1"));
        assert!(is_pq_public_key(&public));
        assert!(!is_legacy_public_key(&public));
        assert!(is_public_key(&public));
        assert_eq!(public_key_of(&private).as_deref(), Some(public.as_str()));
        let short = short_public_key(&public);
        assert!(short.len() < public.len());
        assert!(short.starts_with("age1pq1"));
        assert!(short.contains("..."));

        let legacy_id = age::x25519::Identity::generate();
        let legacy_priv = legacy_id.to_string().expose_secret().to_string();
        let legacy_pub = legacy_id.to_public().to_string();
        assert!(legacy_priv.starts_with("AGE-SECRET-KEY-1"));
        assert!(legacy_pub.starts_with("age1"));
        assert!(!is_pq_public_key(&legacy_pub));
        assert!(is_legacy_public_key(&legacy_pub));
        assert!(is_public_key(&legacy_pub));
        assert_eq!(
            public_key_of(&legacy_priv).as_deref(),
            Some(legacy_pub.as_str())
        );
        assert_eq!(short_public_key(&legacy_pub), legacy_pub);

        assert_eq!(public_key_of("nope"), None);
        assert!(!is_public_key("nope"));
    }

    #[test]
    fn passphrase_round_trip() {
        let (_, public) = generate_key();
        let plain = format!("# comment\n# public key: {public}\nsecret\n");
        let armored = encrypt_passphrase(&plain, "correct horse battery staple").unwrap();
        assert!(is_encrypted_key_file(&armored));
        assert!(!armored.contains("secret"));
        let decrypted = decrypt_passphrase(&armored, "correct horse battery staple").unwrap();
        assert_eq!(decrypted.as_str(), plain);
        assert!(decrypt_passphrase(&armored, "wrong passphrase").is_err());
    }
}
