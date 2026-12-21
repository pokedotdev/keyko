//! Recovery codes: your personal key, encrypted with age scrypt under a generated code in
//! `secrets/recovery/<person>.age`, so a new machine gets it back without another machine or a
//! teammate. The code is the scrypt passphrase as printed, so `age -d` opens the file too.

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::*;
use crate::warn;

const RECOVERY_PREFIX: &str = "KEYKO-RECOVERY-";
/// Crockford base32: no I, L, O or U, so a code reads back unambiguously.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// 27 random symbols (135 bits) and one check symbol, in groups of four.
const RANDOM_SYMBOLS: usize = 27;
const GROUP: usize = 4;

/// A new recovery code, `KEYKO-RECOVERY-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`.
fn new_code() -> Result<Zeroizing<String>> {
    let mut bytes = Zeroizing::new([0u8; RANDOM_SYMBOLS]);
    getrandom::fill(&mut bytes[..]).map_err(|e| format!("no randomness: {e}"))?;
    // 256 is a multiple of 32, so each symbol is uniform.
    let body: Zeroizing<String> = Zeroizing::new(
        bytes
            .iter()
            .map(|b| ALPHABET[usize::from(b & 31)] as char)
            .collect(),
    );
    Ok(format_code(&body))
}

/// The check symbol of a code's random symbols, so a mistyped code is caught before use.
fn check_symbol(body: &str) -> char {
    ALPHABET[usize::from(Sha256::digest(body.as_bytes())[0] & 31)] as char
}

fn format_code(body: &str) -> Zeroizing<String> {
    let symbols = Zeroizing::new(format!("{body}{}", check_symbol(body)));
    let groups: Vec<&str> = (0..symbols.len())
        .step_by(GROUP)
        .map(|i| &symbols[i..(i + GROUP).min(symbols.len())])
        .collect();
    Zeroizing::new(format!("{RECOVERY_PREFIX}{}", groups.join("-")))
}

/// What a typed recovery code turned out to be.
#[derive(Debug, PartialEq, Eq)]
enum Parsed {
    /// The code as printed: the passphrase of a recovery file.
    Code(Zeroizing<String>),
    /// The right shape, but the check symbol does not match: a typo.
    Typo,
    NotACode,
}

/// Reads a code typed in any case, with or without the prefix, dashes or spaces, and with
/// I, L and O for 1, 1 and 0.
fn parse_code(input: &str) -> Parsed {
    let upper: Zeroizing<String> = Zeroizing::new(
        input
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>()
            .to_ascii_uppercase(),
    );
    let rest = upper
        .strip_prefix(RECOVERY_PREFIX)
        .or_else(|| upper.strip_prefix("KEYKORECOVERY"))
        .unwrap_or(&upper);
    let symbols: Zeroizing<String> = Zeroizing::new(
        rest.chars()
            .filter(|c| *c != '-')
            .map(|c| match c {
                'I' | 'L' => '1',
                'O' => '0',
                c => c,
            })
            .collect(),
    );
    if symbols.len() != RANDOM_SYMBOLS + 1 || !symbols.bytes().all(|b| ALPHABET.contains(&b)) {
        return Parsed::NotACode;
    }
    let (body, check) = symbols.split_at(RANDOM_SYMBOLS);
    if !check.starts_with(check_symbol(body)) {
        return Parsed::Typo;
    }
    Parsed::Code(format_code(body))
}

/// A recovery code from the terminal or stdin; None when nothing was entered.
fn read_recovery_code(prompt: &str) -> Result<Option<Zeroizing<String>>> {
    let Some(input) = read_code(prompt)? else {
        return Ok(None);
    };
    match parse_code(&input) {
        Parsed::Code(code) => Ok(Some(code)),
        Parsed::Typo => fail_code(
            "RECOVERY_CODE_INVALID",
            "that recovery code has a typo; check it and try again",
        ),
        Parsed::NotACode => fail_code(
            "RECOVERY_CODE_INVALID",
            format!("that is not a recovery code (they look like {RECOVERY_PREFIX}XXXX-XXXX-...)"),
        ),
    }
}

/// The text of a recovery file before encryption: a key file, as `key.txt` holds it.
fn key_file_text(person: &str, private: &[Zeroizing<String>]) -> Zeroizing<String> {
    let mut text = Zeroizing::new(format!("# keyko personal key of {person}\n"));
    for key in private {
        if let Some(public) = keyko_core::public_key_of(key) {
            text.push_str(&format!("# public key: {public}\n"));
        }
        text.push_str(key);
        text.push('\n');
    }
    text
}

/// Refuses under coding agents, whatever [agents] allows: a recovery code opens every level of
/// its person in every project, so it must never pass through an agent's transcript.
fn refuse_agent(what: &str) -> Result<()> {
    if crate::keys::is_agent() {
        return Err(Error::new(
            "AGENT_REFUSED",
            format!(
                "agents cannot {what}: a recovery code must never pass through an agent; ask the user to run it: {}",
                this_command()
            ),
        )
        .with_action(this_command()));
    }
    Ok(())
}

/// Whether `keyko join` got a recovery code (or a mistyped one) rather than an invite code.
pub(super) fn is_recovery_code(input: &str) -> bool {
    let upper = input.trim().to_ascii_uppercase();
    upper.starts_with(RECOVERY_PREFIX)
        || upper.starts_with("KEYKORECOVERY")
        || parse_code(input) != Parsed::NotACode
}

/// `keyko join` with a recovery code: finds the recovery file it opens (`name`'s, else yours by
/// git's user.name first, then the others), checks it holds that person's current key, and
/// writes it as your personal key file. Nothing in the repository changes.
pub(super) fn restore(project: &Project, input: &str, name: Option<&str>) -> Result<()> {
    refuse_agent("restore a key with a recovery code")?;
    let code = match parse_code(input) {
        Parsed::Code(code) => code,
        Parsed::Typo => {
            return fail_code(
                "RECOVERY_CODE_INVALID",
                "that recovery code has a typo; check it and try again",
            );
        }
        Parsed::NotACode => {
            return fail_code(
                "RECOVERY_CODE_INVALID",
                format!(
                    "that is not a recovery code (they look like {RECOVERY_PREFIX}XXXX-XXXX-...)"
                ),
            );
        }
    };
    let path = match resolve_personal_key_source(false)? {
        PersonalKeySource::Command { .. } => {
            return fail(format!(
                "your key comes from key_cmd ({}); a recovery code restores a key file, so remove \
                 key_cmd first, or keep using it",
                crate::keys::user_config_file().display()
            ));
        }
        PersonalKeySource::File(path) | PersonalKeySource::AgentFile(path) => path,
    };
    if path.exists() {
        return fail(format!(
            "{} exists and holds no key of anyone in [people] here; move it away, then run: keyko join",
            path.display()
        ));
    }

    let names = project.recovery_names();
    let candidates: Vec<String> = match name {
        Some(name) => {
            if !names.iter().any(|n| n == name) {
                return fail(format!(
                    "{name} has no recovery file in secrets/recovery/; if it was set up recently, \
                     git pull and try again"
                ));
            }
            vec![name.to_string()]
        }
        None => {
            let me = suggested_name();
            let mut list: Vec<String> = names.iter().filter(|n| **n == me).cloned().collect();
            list.extend(names.iter().filter(|n| **n != me).cloned());
            list
        }
    };
    if candidates.is_empty() {
        return fail(
            "secrets/recovery/ holds no recovery file; if you set one up recently, git pull and try again",
        );
    }
    let mut opened = None;
    for person in &candidates {
        let file = project.recovery_file(person);
        let armored = std::fs::read_to_string(&file)
            .map_err(|e| format!("cannot read {}: {e}", project.show(&file)))?;
        if let Ok(plain) = decrypt_passphrase(&armored, &code) {
            opened = Some((person.clone(), plain));
            break;
        }
    }
    let Some((person, plain)) = opened else {
        return fail_code(
            "RECOVERY_NO_MATCH",
            match name {
                Some(name) => format!("that code does not open secrets/recovery/{name}.age"),
                None => {
                    "that code opens no file in secrets/recovery/; check it, or git pull if you \
                     set it up recently"
                        .to_string()
                }
            },
        );
    };

    let Some(entry) = project.config.people.get(&person) else {
        return fail(format!(
            "the code opens secrets/recovery/{person}.age, but {person} is not in [people]"
        ));
    };
    let (private, public) = parse_key_pairs(&plain);
    if private.is_empty() || !public.contains(&entry.key) {
        return fail_code(
            "RECOVERY_STALE",
            format!(
                "secrets/recovery/{person}.age holds an old key of {person}; restore it on a machine \
             with the current key (copy the key file there), then run keyko recovery rotate"
            ),
        );
    }
    if let Some(parent) = path.parent().filter(|p| !p.exists()) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700)).ok();
    }
    write_private_new(&path, &plain)?;
    info(&format!("restored your key to {}", path.display()));
    println!(
        "You are {person} in {}, with levels {}. Check with: keyko whoami
         To protect the key with a passphrase on this machine: keyko keygen --lock",
        project.config.project,
        entry.levels.join(", ")
    );
    Ok(())
}

impl Ctx {
    pub(super) fn recovery(&self, cmd: Option<RecoveryCmd>) -> Result<()> {
        match cmd {
            None => self.recovery_status(),
            Some(RecoveryCmd::Setup { no_push }) => self.recovery_write(false, no_push),
            Some(RecoveryCmd::Rotate { no_push }) => self.recovery_write(true, no_push),
            Some(RecoveryCmd::Verify { name }) => self.recovery_verify(name),
            Some(RecoveryCmd::Remove { name, no_push }) => self.recovery_remove(name, no_push),
        }
    }

    fn recovery_file(&self, person: &str) -> PathBuf {
        self.project.recovery_file(person)
    }

    /// The person in [people] this machine's personal key belongs to, or a fallback name.
    fn person_or(&self, name: Option<String>) -> Result<String> {
        let name = match name {
            Some(name) => name,
            None => match Keys::new(&self.project).mine().person {
                Some((person, _)) => person,
                None => suggested_name(),
            },
        };
        if !self.config().people.contains_key(&name) {
            return fail(format!("{name} is not in [people] in secrets/config.toml"));
        }
        Ok(name)
    }

    /// `setup` (a code from another project, or a new one) and `rotate` (always a new one).
    fn recovery_write(&self, rotate: bool, no_push: bool) -> Result<()> {
        let action = if rotate { "rotate" } else { "set up" };
        refuse_agent(&format!("{action} a recovery code"))?;
        let keys = Keys::new(&self.project);
        let mine = keys.try_mine()?;
        let Some((person, public)) = mine.person.clone() else {
            return fail(
                "no personal key on this machine belongs to anyone in [people]; a recovery code \
                 holds your own key, so run this where your key is",
            );
        };
        let file = mine
            .files
            .iter()
            .find(|f| f.public.contains(&public))
            .ok_or_else(|| format!("cannot find the key file of {person}"))?;
        let private = file.private_keys()?;
        if !private
            .iter()
            .any(|k| keyko_core::public_key_of(k).as_deref() == Some(public.as_str()))
        {
            return fail(format!(
                "your key file does not hold {person}'s key {public}"
            ));
        }

        let path = self.recovery_file(&person);
        let exists = path.exists();
        if exists && !rotate {
            return fail(format!(
                "{} exists; to replace it with a new code: keyko recovery rotate",
                self.project.show(&path)
            ));
        }
        if !exists && rotate {
            return fail(format!(
                "{person} has no recovery file; create one with: keyko recovery setup"
            ));
        }
        let git = Git::of(&self.project);
        if let Some(git) = &git {
            git.require_clean()?;
        }

        let reused = if rotate {
            None
        } else {
            read_recovery_code(
                "Recovery code you already use in another project (hidden; press Enter for a new one): ",
            )?
        };
        let is_new = reused.is_none();
        let code = match reused {
            Some(code) => code,
            None => new_code()?,
        };
        let armored = encrypt_passphrase(&key_file_text(&person, &private), &code)?;
        std::fs::create_dir_all(self.project.recovery_dir()).map_err(|e| {
            format!(
                "cannot create {}: {e}",
                self.project.show(&self.project.recovery_dir())
            )
        })?;
        std::fs::write(&path, armored)
            .map_err(|e| format!("cannot write {}: {e}", self.project.show(&path)))?;

        let shared = match &git {
            Some(git) => git.commit(
                &format!(
                    "secrets: {} recovery file of {person}",
                    if rotate { "rotate" } else { "add" }
                ),
                !no_push,
            ),
            None => Shared::NotGit,
        };
        info(&format!(
            "wrote {}; {}",
            self.project.show(&path),
            shared.describe()
        ));
        if is_new {
            println!(
                "Your recovery code (shown once; keep it in your password manager or on paper):\n\n  {}\n\n\
                 It opens your key, so every level you have in every project: guard it like the key. \
                 On a new machine, keyko join asks for it.",
                code.as_str()
            );
        } else {
            println!("Your recovery code from the other project now opens this file too.");
        }
        if rotate {
            warn(
                "the old code still opens the old file in git history; if it may have leaked, \
                 replace your key instead (keyko keygen, then keyko people add with the new key)",
            );
        }
        if !exists {
            info(
                "teammates on keyko before 0.5.3 see keyko check errors for secrets/recovery/ until they upgrade",
            );
        }
        Ok(())
    }

    fn recovery_verify(&self, name: Option<String>) -> Result<()> {
        refuse_agent("check a recovery code")?;
        let person = self.person_or(name)?;
        let path = self.recovery_file(&person);
        if !path.is_file() {
            return fail(format!(
                "{person} has no recovery file; create one with: keyko recovery setup"
            ));
        }
        let code = read_recovery_code("Recovery code (hidden): ")?
            .ok_or_else(|| "no recovery code given".to_string())?;
        let armored = std::fs::read_to_string(&path)
            .map_err(|e| format!("cannot read {}: {e}", self.project.show(&path)))?;
        let plain = decrypt_passphrase(&armored, &code).map_err(|_| {
            Error::new(
                "RECOVERY_NO_MATCH",
                format!("that code does not open {}", self.project.show(&path)),
            )
        })?;
        let (_, public) = parse_key_pairs(&plain);
        let want = &self.config().people[&person].key;
        if !public.contains(want) {
            return fail_code(
                "RECOVERY_STALE",
                format!(
                    "{} holds an old key of {person}; set it up again from a machine with the current key: \
                 keyko recovery rotate",
                    self.project.show(&path)
                ),
            );
        }
        info(&format!(
            "the code opens {} and it holds {person}'s current key",
            self.project.show(&path)
        ));
        Ok(())
    }

    fn recovery_remove(&self, name: Option<String>, no_push: bool) -> Result<()> {
        refuse_agent("remove a recovery file")?;
        // A file left by someone no longer in [people] can go too.
        let person = match name {
            Some(name) if self.recovery_file(&name).is_file() => name,
            name => self.person_or(name)?,
        };
        let path = self.recovery_file(&person);
        if !path.is_file() {
            return fail(format!("{person} has no recovery file"));
        }
        let git = Git::of(&self.project);
        if let Some(git) = &git {
            git.require_clean()?;
        }
        std::fs::remove_file(&path)
            .map_err(|e| format!("cannot remove {}: {e}", self.project.show(&path)))?;
        let shared = match &git {
            Some(git) => git.commit(
                &format!("secrets: remove recovery file of {person}"),
                !no_push,
            ),
            None => Shared::NotGit,
        };
        info(&format!(
            "removed {}; {}",
            self.project.show(&path),
            shared.describe()
        ));
        warn(
            "the code still opens the old file in git history; if it may have leaked, replace the key \
             (keyko keygen, then keyko people add with the new key)",
        );
        Ok(())
    }

    fn recovery_status(&self) -> Result<()> {
        let names = self.project.recovery_names();
        let me = Keys::new(&self.project).mine().person.map(|(p, _)| p);
        let git = Git::of(&self.project);
        if crate::output::json() {
            let files: Vec<serde_json::Value> = names
                .iter()
                .map(|name| {
                    let you = me.as_deref() == Some(name.as_str());
                    serde_json::json!({
                        "name": name,
                        "in_people": self.config().people.contains_key(name),
                        "you": you,
                        "push_state": git
                            .as_ref()
                            .filter(|_| you)
                            .map(|g| g.pushed(&self.recovery_file(name)).0),
                    })
                })
                .collect();
            crate::output::print_data(serde_json::json!({
                "you": me,
                "you_have_one": me.as_ref().is_some_and(|m| names.contains(m)),
                "files": files,
            }));
            return Ok(());
        }
        if names.is_empty() {
            println!("Nobody has a recovery file in secrets/recovery/.");
        }
        for name in &names {
            let mut notes = Vec::new();
            if me.as_deref() == Some(name.as_str()) {
                notes.push("you".to_string());
                if let Some(git) = &git {
                    notes.push(git.pushed(&self.recovery_file(name)).1.to_string());
                }
            }
            if !self.config().people.contains_key(name) {
                notes.push("not in [people]".into());
            }
            if notes.is_empty() {
                println!("{name}");
            } else {
                println!("{name}  ({})", notes.join(", "));
            }
        }
        if let Some(me) = &me
            && !names.contains(me)
        {
            info("you have no recovery file; create one with: keyko recovery setup");
        }
        Ok(())
    }
}

impl Ctx {
    /// Deletes `person`'s recovery file, if any, after their key was replaced or they left:
    /// it holds a key that no longer opens anything here. The caller's commit takes it along.
    pub(super) fn drop_recovery_file(&self, person: &str, why: &str) -> Result<()> {
        let path = self.recovery_file(person);
        if !path.is_file() {
            return Ok(());
        }
        std::fs::remove_file(&path)
            .map_err(|e| format!("cannot remove {}: {e}", self.project.show(&path)))?;
        warn(&format!(
            "removed {} ({why}); its code still opens the old file in git history",
            self.project.show(&path)
        ));
        Ok(())
    }
}

/// Whether a file is on the upstream branch as it is here; `(token for --json, text)`.
const PUSHED: (&str, &str) = ("pushed", "pushed");
const NOT_PUSHED: (&str, &str) = ("not_pushed", "not pushed yet");
const NO_UPSTREAM: (&str, &str) = ("no_upstream", "no upstream branch; push it");
const PUSH_UNKNOWN: (&str, &str) = ("unknown", "push state unknown");

impl Git {
    /// Whether `file` is on the upstream branch as it is here, without fetching.
    pub(super) fn pushed(&self, file: &Path) -> (&'static str, &'static str) {
        let Ok(rel) = file.strip_prefix(&self.root) else {
            return PUSH_UNKNOWN;
        };
        let local = self.run(&["hash-object", "--", &rel.to_string_lossy()]);
        let remote = self.run(&[
            "rev-parse",
            "--verify",
            "-q",
            &format!("@{{u}}:./{}", rel.to_string_lossy()),
        ]);
        let upstream = self.run(&["rev-parse", "--verify", "-q", "@{u}"]);
        match (local, remote, upstream) {
            (_, _, Err(_)) => NO_UPSTREAM,
            (Ok(l), Ok(r), _) if l.trim() == r.trim() => PUSHED,
            _ => NOT_PUSHED,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_round_trip_and_catch_typos() {
        let code = new_code().unwrap();
        assert!(code.starts_with(RECOVERY_PREFIX));
        let body = &code[RECOVERY_PREFIX.len()..];
        assert_eq!(body.len(), 28 + 6);
        assert_eq!(parse_code(&code), Parsed::Code(code.clone()));
        // Any case, no prefix, no dashes, spaces, and I/L/O for 1/1/0.
        let loose = body.replace('-', " ").to_lowercase();
        assert_eq!(parse_code(&loose), Parsed::Code(code.clone()));
        let squashed = code.replace('-', "");
        assert_eq!(parse_code(&squashed), Parsed::Code(code.clone()));
        let with_letters = code.replace('1', "l").replace('0', "o");
        assert_eq!(parse_code(&with_letters), Parsed::Code(code.clone()));

        // One changed symbol is a typo (the check symbol misses 1 in 32; this one is fixed).
        let typo = "KEYKO-RECOVERY-0000-0000-0000-0000-0000-0000-000";
        let good = format_code(&"0".repeat(RANDOM_SYMBOLS));
        let check = good.chars().last().unwrap();
        let wrong = ALPHABET
            .iter()
            .map(|&b| b as char)
            .find(|c| *c != check)
            .unwrap();
        assert_eq!(parse_code(&format!("{typo}{wrong}")), Parsed::Typo);
        assert_eq!(parse_code(&format!("{typo}{check}")), Parsed::Code(good));

        assert!(is_recovery_code(&code.to_lowercase()));
        assert!(is_recovery_code(&format!("{typo}{wrong}")));
        assert!(is_recovery_code("keyko-recovery-oops"));
        assert!(!is_recovery_code("KEYKO-INVITE-ABC"));
        assert_eq!(parse_code("KEYKO-INVITE-ABC"), Parsed::NotACode);
        assert_eq!(parse_code("KEYKO-RECOVERY-1234"), Parsed::NotACode);
        assert_eq!(parse_code(""), Parsed::NotACode);
    }

    #[test]
    fn the_code_as_printed_is_the_passphrase() {
        let (private, public) = generate_key();
        let code = new_code().unwrap();
        let text = key_file_text("alice", &[private]);
        let armored = encrypt_passphrase(&text, &code).unwrap();
        let Parsed::Code(typed) = parse_code(&code.to_lowercase()) else {
            panic!("not parsed");
        };
        let plain = decrypt_passphrase(&armored, &typed).unwrap();
        assert_eq!(parse_key_pairs(&plain).1, vec![public]);
    }
}
