//! Which age identity sops gets: `SOPS_AGE_KEY`/`SOPS_AGE_KEY_FILE` when set (CI, Cloudflare
//! Pages); else your own key for the levels `[people]` gives you, plus level keys fetched from the
//! key server into memory for the rest; else the break-glass key file. Commands that re-encrypt
//! get the break-glass key alongside.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::Command;

use keyko_core::{
    AccessResponse, KeysResponse, decrypt_passphrase, is_encrypted_key_file, is_pq_public_key,
    is_public_key, public_key_of,
};
use zeroize::{Zeroize, Zeroizing};

use crate::config::Project;
use crate::{Result, fail, warn};

/// What sops gets in its environment.
#[derive(Clone)]
pub enum KeyEnv {
    /// The caller set SOPS_AGE_KEY or SOPS_AGE_KEY_FILE.
    Inherit,
    /// Private keys for SOPS_AGE_KEY, one per line. Only ever in memory and sops's environment.
    Keys(Zeroizing<String>),
    /// No key: enough to encrypt a new file.
    None,
}

impl std::fmt::Debug for KeyEnv {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KeyEnv::Inherit => f.write_str("Inherit"),
            KeyEnv::Keys(_) => f.write_str("Keys(\"<redacted>\")"),
            KeyEnv::None => f.write_str("None"),
        }
    }
}

pub struct Keys<'a> {
    project: &'a Project,
    /// Coding agent detected via standard agent environment variables.
    pub agent: bool,
    /// Level keys fetched so far: each invocation asks the server at most once per level.
    fetched: RefCell<BTreeMap<String, Zeroizing<String>>>,
    /// Passphrase-unlocked key files cached for this invocation so prompts happen at most once.
    unlocked: RefCell<BTreeMap<PathBuf, Vec<Zeroizing<String>>>>,
    /// Cached result of resolving the caller's own keys for this invocation.
    mine_cache: RefCell<Option<Result<Mine>>>,
}

/// Environment variables set by coding agents (generic standards and known tools).
pub const AGENT_ENV_VARS: &[&str] = &[
    "KEYKO_AGENT",
    "AI_AGENT",
    "CODING_AGENT",
    "CLAUDECODE",
    "CODEX_CI",
    "CODEX_SANDBOX",
    "GEMINI_CLI",
    "OPENCODE",
    "CURSOR_AGENT",
    "CLINE_ACTIVE",
    "AIDER",
    "AMP_CURRENT_THREAD_ID",
    "ANTIGRAVITY_AGENT",
];

pub fn is_agent() -> bool {
    AGENT_ENV_VARS.iter().any(|name| {
        std::env::var_os(name).is_some_and(|v| {
            !v.is_empty() && v != "0" && v.to_str().is_none_or(|s| !s.eq_ignore_ascii_case("false"))
        })
    })
}

fn env_set(name: &str) -> bool {
    std::env::var_os(name).is_some_and(|v| !v.is_empty())
}

/// Your own key: KEYKO_KEY_FILE, else `keyko/key.txt` in the user's config directory
/// (`$XDG_CONFIG_HOME`, else `~/.config`). One key per person, for every project. A key made
/// before the rename, at `tierkey/key.txt`, is used while there is none at the new path.
pub fn personal_key_file() -> PathBuf {
    if let Some(file) = std::env::var_os("KEYKO_KEY_FILE").filter(|v| !v.is_empty()) {
        return PathBuf::from(file);
    }
    let config = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .unwrap_or_else(|| PathBuf::from(".config"));
    let file = config.join("keyko").join("key.txt");
    let old = config.join("tierkey").join("key.txt");
    if !file.exists() && old.exists() {
        old
    } else {
        file
    }
}

/// The public-key sidecar path for a passphrase-encrypted key file (`key.txt` -> `key.txt.pub`).
pub fn pub_sidecar(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".pub");
    PathBuf::from(name)
}

/// Reads an existing passphrase from `KEYKO_PASSPHRASE` or a hidden terminal prompt.
pub fn read_passphrase(prompt: &str) -> Result<Zeroizing<String>> {
    if let Some(pass) = std::env::var_os("KEYKO_PASSPHRASE")
        .and_then(|v| v.into_string().ok())
        .filter(|v| !v.is_empty())
    {
        return Ok(Zeroizing::new(pass));
    }
    if std::io::stdin().is_terminal() || std::io::stderr().is_terminal() {
        let pass = rpassword::prompt_password(prompt)
            .map_err(|e| format!("cannot read passphrase: {e}"))?;
        return Ok(Zeroizing::new(pass));
    }
    fail("key file is passphrase-protected; run in a terminal or set KEYKO_PASSPHRASE")
}

/// Reads and confirms a new passphrase from `KEYKO_PASSPHRASE` or hidden terminal prompts.
pub fn read_new_passphrase(prompt: &str) -> Result<Zeroizing<String>> {
    if let Some(pass) = std::env::var_os("KEYKO_PASSPHRASE")
        .and_then(|v| v.into_string().ok())
        .filter(|v| !v.is_empty())
    {
        return Ok(Zeroizing::new(pass));
    }
    if std::io::stdin().is_terminal() || std::io::stderr().is_terminal() {
        let first = Zeroizing::new(
            rpassword::prompt_password(prompt)
                .map_err(|e| format!("cannot read passphrase: {e}"))?,
        );
        if first.is_empty() {
            return fail("passphrase cannot be empty");
        }
        let second = Zeroizing::new(
            rpassword::prompt_password("Confirm passphrase: ")
                .map_err(|e| format!("cannot read passphrase: {e}"))?,
        );
        if *first != *second {
            return fail("passphrases do not match");
        }
        return Ok(first);
    }
    fail("setting a passphrase needs a terminal or KEYKO_PASSPHRASE")
}

/// Extracts `(private, public)` age key pairs from key file text.
pub fn parse_key_pairs(text: &str) -> (Vec<Zeroizing<String>>, Vec<String>) {
    let mut private = Vec::new();
    let mut public = Vec::new();
    for line in text
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("AGE-SECRET-KEY-"))
    {
        if let Some(pub_key) = public_key_of(line) {
            private.push(Zeroizing::new(line.to_string()));
            public.push(pub_key);
        }
    }
    (private, public)
}

/// The age identities in a key file.
#[derive(Clone)]
pub struct KeyFile {
    pub path: PathBuf,
    /// `AGE-SECRET-KEY-PQ-1...` or legacy `AGE-SECRET-KEY-1...` lines; None until unlocked.
    private: Option<Vec<Zeroizing<String>>>,
    /// Their public keys, in the same order.
    pub public: Vec<String>,
}

fn check_private_key_permissions(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        use std::sync::{Mutex, OnceLock};
        static WARNED: OnceLock<Mutex<BTreeSet<PathBuf>>> = OnceLock::new();
        let Ok(meta) = std::fs::metadata(path) else {
            return;
        };
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 == 0 {
            return;
        }
        let set = WARNED.get_or_init(|| Mutex::new(BTreeSet::new()));
        if let Ok(mut guard) = set.lock()
            && guard.insert(path.to_path_buf())
        {
            warn(&format!(
                "{} has permissions {:04o}; private keys should be 0600 (run: chmod 600 {})",
                path.display(),
                mode,
                shell_quote(&path.display().to_string())
            ));
        }
    }
}

impl KeyFile {
    /// Reads and parses a key file, propagating passphrase decryption errors when no `.pub`
    /// sidecar is present. Returns `Ok(None)` when missing or holding no valid age keys.
    pub fn try_read(path: &Path) -> Result<Option<KeyFile>> {
        check_private_key_permissions(path);
        let text = match std::fs::read_to_string(path) {
            Ok(s) => Zeroizing::new(s),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return fail(format!("cannot read {}: {e}", path.display())),
        };
        if is_encrypted_key_file(&text) {
            let public: Vec<String> = std::fs::read_to_string(pub_sidecar(path))
                .ok()
                .map(|s| {
                    s.lines()
                        .map(str::trim)
                        .filter(|l| !l.is_empty() && !l.starts_with('#') && is_public_key(l))
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            if !public.is_empty() {
                return Ok(Some(KeyFile {
                    path: path.to_path_buf(),
                    private: None,
                    public,
                }));
            }
            if is_agent() {
                return fail(format!(
                    "your key file {} is passphrase-protected; agents cannot unlock it — ask the user to run it: {}",
                    path.display(),
                    this_command()
                ));
            }
            let pass = read_passphrase(&format!("Passphrase for {}: ", path.display()))?;
            let plain = decrypt_passphrase(&text, &pass)?;
            let (private, public) = parse_key_pairs(&plain);
            return Ok((!private.is_empty()).then(|| KeyFile {
                path: path.to_path_buf(),
                private: Some(private),
                public,
            }));
        }
        let (private, public) = parse_key_pairs(&text);
        Ok((!private.is_empty()).then(|| KeyFile {
            path: path.to_path_buf(),
            private: Some(private),
            public,
        }))
    }

    pub fn private_keys(&self) -> Result<Vec<Zeroizing<String>>> {
        if let Some(keys) = &self.private {
            return Ok(keys.clone());
        }
        if is_agent() {
            return fail(format!(
                "your key file {} is passphrase-protected; agents cannot unlock it — ask the user to run it: {}",
                self.path.display(),
                this_command()
            ));
        }
        let text = std::fs::read_to_string(&self.path)
            .map_err(|e| format!("cannot read {}: {e}", self.path.display()))?;
        let pass = read_passphrase(&format!("Passphrase for {}: ", self.path.display()))?;
        let plain = decrypt_passphrase(&text, &pass)?;
        let (private, _) = parse_key_pairs(&plain);
        if private.is_empty() {
            return fail(format!("{} holds no age key", self.path.display()));
        }
        Ok(private)
    }

    pub fn has_pq(&self) -> bool {
        self.public.iter().any(|k| is_pq_public_key(k))
    }

    pub fn preferred_public(&self) -> Option<&str> {
        self.public
            .iter()
            .find(|k| is_pq_public_key(k))
            .or_else(|| self.public.first())
            .map(String::as_str)
    }
}

/// The keys of the person running keyko, as this project sees them.
#[derive(Clone)]
pub struct Mine {
    /// Key files to hand to sops: your own, and `.age/key.txt` when it is a person's key.
    pub files: Vec<KeyFile>,
    /// Who you are in `[people]`, and with which key.
    pub person: Option<(String, String)>,
    /// Under an agent: your key file is a break-glass key, which agents never use.
    pub blocked_break_glass: bool,
}

impl Mine {
    pub fn public(&self) -> Option<&str> {
        match &self.person {
            Some((_, key)) => Some(key),
            None => self.files.first().and_then(|f| f.preferred_public()),
        }
    }
}

/// A command line to repeat, for error messages: `keyko run production/api -- ./deploy.sh`.
pub fn this_command() -> String {
    std::iter::once("keyko".to_string())
        .chain(std::env::args().skip(1).map(|a| shell_quote(&a)))
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn shell_quote(arg: &str) -> String {
    let plain = !arg.is_empty()
        && arg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_-./:=,@%+".contains(c));
    if plain {
        arg.to_string()
    } else {
        format!("'{}'", arg.replace('\'', "'\\''"))
    }
}

/// A name for someone in `[people]`: git's user.name, else $USER, as lowercase dashed words.
pub fn suggested_name() -> String {
    let git = Command::new("git")
        .args(["config", "user.name"])
        .env_remove("KEYKO_PASSPHRASE")
        .env_remove("TIERKEY_PASSPHRASE")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
    git.into_iter()
        .chain(std::env::var("USER").ok())
        .find_map(|n| to_name(&n))
        .unwrap_or_else(|| "me".into())
}

/// Lowercase letters and digits in dash-separated words, or None when nothing is left.
pub fn to_name(text: &str) -> Option<String> {
    let mapped: String = text
        .to_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_lowercase() || c.is_ascii_digit() {
                c
            } else {
                '-'
            }
        })
        .collect();
    let name = mapped
        .split('-')
        .filter(|w| !w.is_empty())
        .collect::<Vec<_>>()
        .join("-");
    (!name.is_empty()).then_some(name)
}

impl<'a> Keys<'a> {
    pub fn new(project: &'a Project) -> Keys<'a> {
        Keys {
            project,
            agent: is_agent(),
            fetched: RefCell::new(BTreeMap::new()),
            unlocked: RefCell::new(BTreeMap::new()),
            mine_cache: RefCell::new(None),
        }
    }

    fn unlock_file(&self, file: &KeyFile) -> Result<Vec<Zeroizing<String>>> {
        if let Some(cached) = self.unlocked.borrow().get(&file.path) {
            return Ok(cached.clone());
        }
        let keys = file.private_keys()?;
        self.unlocked
            .borrow_mut()
            .insert(file.path.clone(), keys.clone());
        Ok(keys)
    }

    /// The key server's URL: KEYKO_SERVER (empty or `off` disables it), else the config's.
    pub fn server(&self) -> Option<String> {
        match std::env::var("KEYKO_SERVER") {
            Ok(v) if v.is_empty() || v == "off" => None,
            Ok(v) => Some(v),
            Err(_) => self.project.config.server.clone(),
        }
        .map(|s| s.trim_end_matches('/').to_string())
    }

    /// KEYKO_BREAK_GLASS_KEY_FILE, else `.age/key.txt` next to the main checkout's git
    /// directory, so every worktree shares it.
    pub fn break_glass_file(&self) -> PathBuf {
        if let Some(file) = std::env::var_os("KEYKO_BREAK_GLASS_KEY_FILE") {
            return PathBuf::from(file);
        }
        let common = Command::new("git")
            .arg("-C")
            .arg(&self.project.root)
            .args(["rev-parse", "--path-format=absolute", "--git-common-dir"])
            .env_remove("KEYKO_PASSPHRASE")
            .env_remove("TIERKEY_PASSPHRASE")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| PathBuf::from(String::from_utf8_lossy(&o.stdout).trim()));
        let base = common
            .as_deref()
            .and_then(|c| c.parent())
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| self.project.root.clone());
        base.join(".age").join("key.txt")
    }

    pub fn try_mine(&self) -> Result<Mine> {
        if let Some(cached) = self.mine_cache.borrow().as_ref() {
            return cached.clone();
        }
        let res = self.compute_mine();
        *self.mine_cache.borrow_mut() = Some(res.clone());
        res
    }

    /// Your key file, and `.age/key.txt` when the config lists its key under `[people]` (as in
    /// projects that kept one key per person there).
    pub fn mine(&self) -> Mine {
        self.try_mine().unwrap_or_else(|_| Mine {
            files: Vec::new(),
            person: None,
            blocked_break_glass: false,
        })
    }

    fn compute_mine(&self) -> Result<Mine> {
        let config = &self.project.config;
        let is_break_glass = |f: &KeyFile| f.public.iter().any(|k| config.break_glass.contains(k));
        let person_in = |f: &KeyFile| {
            f.public
                .iter()
                .find_map(|k| config.person_of(k).map(|(n, _)| (n.to_string(), k.clone())))
        };
        let mut mine = Mine {
            files: Vec::new(),
            person: None,
            blocked_break_glass: false,
        };
        if let Some(file) = KeyFile::try_read(&personal_key_file())? {
            if self.agent && !config.agents.allow_break_glass && is_break_glass(&file) {
                mine.blocked_break_glass = true;
            } else {
                mine.person = person_in(&file);
                mine.files.push(file);
            }
        }
        if mine.person.is_none()
            && let Some(file) = KeyFile::try_read(&self.break_glass_file())?
            && !is_break_glass(&file)
            && let Some(person) = person_in(&file)
        {
            mine.person = Some(person);
            mine.files.push(file);
        }
        Ok(mine)
    }

    /// An identity for sops that opens files of every level in `levels`.
    pub fn for_levels(&self, levels: &BTreeSet<String>) -> Result<KeyEnv> {
        self.identity(levels, false)
    }

    /// Like `for_levels`, for commands that re-encrypt files (`rekey`, `revoke`, `rotate-level`,
    /// `merge-fix`, `people`): the break-glass key, when there is one, goes along with the
    /// other keys. Files that are not yet encrypted for their level, such as right after a
    /// migration adds levels, only open with it.
    pub fn for_rewrite(&self, levels: &BTreeSet<String>) -> Result<KeyEnv> {
        self.identity(levels, true)
    }

    fn identity(&self, levels: &BTreeSet<String>, with_break_glass: bool) -> Result<KeyEnv> {
        if env_set("SOPS_AGE_KEY") || env_set("SOPS_AGE_KEY_FILE") {
            return Ok(KeyEnv::Inherit);
        }
        if levels.is_empty() {
            return Ok(KeyEnv::None);
        }
        let config = &self.project.config;
        if self.agent
            && let Some(level) = levels.iter().find(|l| !config.agents.allows_level(l))
        {
            return fail(format!(
                "agents can only open {} files, and this needs level {level}; \
                 ask the user to run it: {}",
                config.agents.allowed_files_desc(),
                this_command()
            ));
        }
        let mine = self.try_mine()?;
        let person = mine
            .person
            .as_ref()
            .and_then(|(name, _)| config.people.get(name).map(|p| (name, p)));
        let covers_requested =
            person.is_some_and(|(_, p)| levels.iter().any(|l| p.levels.contains(l)));
        let mut ids: Vec<Zeroizing<String>> = Vec::new();
        if covers_requested {
            for f in &mine.files {
                ids.extend(self.unlock_file(f)?);
            }
        }
        let missing: BTreeSet<String> = levels
            .iter()
            .filter(|l| person.is_none_or(|(_, p)| !p.levels.contains(l)))
            .cloned()
            .collect();
        let break_glass = self.break_glass_file();
        let allow_break_glass = !self.agent || config.agents.allow_break_glass;
        let has_break_glass = allow_break_glass
            && mine.files.iter().all(|f| f.path != break_glass)
            && break_glass.metadata().is_ok_and(|m| m.len() > 0);
        let mut use_break_glass = with_break_glass && has_break_glass;
        let (shared, personal): (BTreeSet<String>, BTreeSet<String>) =
            missing.into_iter().partition(|l| config.is_shared(l));
        if let Some(level) = personal.first() {
            if !has_break_glass {
                return fail(self.no_access(&mine, level));
            }
            use_break_glass = true;
        }
        if !shared.is_empty() {
            match self.server() {
                Some(server) => {
                    crate::http::validate_server_url(&server)?;
                    match self.fetch(&server, &shared) {
                        Ok(keys) => ids.push(keys),
                        Err(e) if has_break_glass => {
                            warn(&format!(
                                "{e}; using the break-glass key {}",
                                break_glass.display()
                            ));
                            use_break_glass = true;
                        }
                        Err(e) => return Err(e),
                    }
                }
                None if has_break_glass => use_break_glass = true,
                None if !config.holders(shared.first().unwrap()).is_empty() => {
                    return fail(self.no_access(&mine, shared.first().unwrap()));
                }
                None if self.agent => {
                    return fail(format!(
                        "agents need the key server or a personal key for {}, \
                         and this project has no key server; run: keyko join",
                        config.agents.levels_summary()
                    ));
                }
                None => {
                    return fail(format!(
                        "this project has no key server and there is no break-glass key at {}; \
                         to open files with your own key, run: keyko join",
                        break_glass.display()
                    ));
                }
            }
        }
        if use_break_glass {
            if !covers_requested
                && allow_break_glass
                && mine.person.is_none()
                && mine
                    .files
                    .iter()
                    .any(|f| f.public.iter().any(|k| config.break_glass.contains(k)))
            {
                for f in &mine.files {
                    ids.extend(self.unlock_file(f)?);
                }
            }
            match KeyFile::try_read(&break_glass)? {
                Some(file) => ids.extend(self.unlock_file(&file)?),
                None => warn(&format!("cannot read a key from {}", break_glass.display())),
            }
        }
        let joined = Zeroizing::new(
            ids.iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join("\n"),
        );
        Ok(KeyEnv::Keys(joined))
    }

    /// Why you cannot open a level through `[people]`, and the command that fixes it.
    pub fn no_access(&self, mine: &Mine, level: &str) -> String {
        let project = &self.project.config.project;
        if mine.blocked_break_glass {
            return format!(
                "your key file {} holds a break-glass key, which agents never use; give the agent \
                 a personal key with level {level} (keyko join, with KEYKO_KEY_FILE set to a new file)",
                personal_key_file().display()
            );
        }
        match (&mine.person, mine.public()) {
            (Some((name, _)), _) => format!(
                "{name} does not have level {level} of {project}; ask a maintainer to run: \
                 keyko people add {name} --levels {level}"
            ),
            (None, Some(public)) => format!(
                "your key is not in [people] of secrets/config.toml; ask a maintainer to run: \
                 keyko people add {} {public} --levels {level}",
                suggested_name()
            ),
            (None, None) => format!(
                "level {level} of {project} opens with personal keys, and you have none at {}; run: keyko join",
                personal_key_file().display()
            ),
        }
    }

    /// The level keys, joined for SOPS_AGE_KEY. Asks the server only for levels not fetched yet.
    fn fetch(&self, server: &str, levels: &BTreeSet<String>) -> Result<Zeroizing<String>> {
        crate::http::validate_server_url(server)?;
        let missing: Vec<&str> = {
            let fetched = self.fetched.borrow();
            levels
                .iter()
                .filter(|l| !fetched.contains_key(*l))
                .map(String::as_str)
                .collect()
        };
        if !missing.is_empty() {
            let project = &self.project.config.project;
            let url = format!("{server}/v1/keys/{project}?levels={}", missing.join(","));
            let body: KeysResponse = get_json(server, &url)?;
            for level in &missing {
                let Some(keys) = body.keys.get(*level) else {
                    let login = body.login.clone();
                    for mut v in body.keys.into_values() {
                        v.zeroize();
                    }
                    return fail(format!(
                        "the key server does not give {login} level {level} of {project}; ask a \
                         maintainer to add you to the group that grants it",
                    ));
                };
                let want = &self.project.config.levels[*level];
                let found = keys
                    .split(',')
                    .any(|k| public_key_of(k).as_deref() == Some(want));
                if !found {
                    warn(&format!(
                        "the key server has no key for the public key secrets/config.toml lists \
                         for level {level}; files may not open"
                    ));
                }
                self.fetched
                    .borrow_mut()
                    .insert(level.to_string(), Zeroizing::new(keys.clone()));
            }
            for mut v in body.keys.into_values() {
                v.zeroize();
            }
        }
        let fetched = self.fetched.borrow();
        let joined = levels
            .iter()
            .flat_map(|l| fetched[l].split(','))
            .collect::<Vec<_>>()
            .join("\n");
        Ok(Zeroizing::new(joined))
    }

    /// Who the key server sees and which levels it would give.
    pub fn access(&self) -> Result<AccessResponse> {
        let Some(server) = self.server() else {
            return fail("this project has no key server (server in secrets/config.toml)");
        };
        crate::http::validate_server_url(&server)?;
        let url = format!("{server}/v1/access/{}", self.project.config.project);
        get_json(&server, &url)
    }
}

fn get_json<T: serde::de::DeserializeOwned>(server: &str, url: &str) -> Result<T> {
    let mut response = crate::http::agent_for(server).get(url).call().map_err(|e| {
        format!("cannot reach the key server at {server} ({e}); are you on the tailnet? (tailscale status)")
    })?;
    let body = Zeroizing::new(
        response
            .body_mut()
            .read_to_string()
            .map_err(|e| format!("cannot read the key server's answer: {e}"))?,
    );
    if response.status() != 200 {
        return fail(format!(
            "the key server refused ({}): {}",
            response.status(),
            crate::http::error_text(&body)
        ));
    }
    serde_json::from_str(&body)
        .map_err(|e| format!("the key server sent an unexpected answer: {e}"))
}
