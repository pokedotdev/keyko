//! Which age identity sops gets: `SOPS_AGE_KEY`/`SOPS_AGE_KEY_FILE` when set (CI, Cloudflare
//! Pages); else your own key (`agent_key_file` in agent mode, `key_cmd` in
//! `~/.config/keyko/config.toml`, `KEYKO_KEY_FILE`, or `~/.config/keyko/key.txt`) for the levels
//! `[people]` gives you, plus level keys fetched from the key server into memory for the rest;
//! else the break-glass key file. Commands that re-encrypt get the break-glass key alongside.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};

use keyko_core::{
    AccessResponse, KeysResponse, decrypt_passphrase, is_encrypted_key_file, is_pq_public_key,
    is_public_key, public_key_of,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::config::Project;
use crate::{Error, Result, fail, fail_code, warn};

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
    /// Levels the user allowed an agent to open.
    approved: BTreeSet<String>,
    /// Level keys fetched so far: each invocation asks the server at most once per level.
    fetched: RefCell<BTreeMap<String, Zeroizing<String>>>,
    /// Passphrase-unlocked or command-fetched keys cached for this invocation so prompts happen at most once.
    unlocked: RefCell<BTreeMap<UnlockKey, Vec<Zeroizing<String>>>>,
    /// Cached result of resolving the caller's own keys for this invocation.
    mine_cache: RefCell<Option<Result<Mine>>>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum UnlockKey {
    File(PathBuf),
    Command(String),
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

/// Set by `keyko mcp`: whoever calls it is an agent, whatever the environment says.
static SERVING_AGENT: AtomicBool = AtomicBool::new(false);

pub fn serve_agent() {
    SERVING_AGENT.store(true, Ordering::Relaxed);
}

pub fn is_agent() -> bool {
    SERVING_AGENT.load(Ordering::Relaxed) || agent_variable_set()
}

fn agent_variable_set() -> bool {
    AGENT_ENV_VARS.iter().any(|name| {
        std::env::var_os(name).is_some_and(|v| {
            !v.is_empty() && v != "0" && v.to_str().is_none_or(|s| !s.eq_ignore_ascii_case("false"))
        })
    })
}

/// Whether the environment hands sops a key directly.
pub fn key_in_environment() -> bool {
    env_set("SOPS_AGE_KEY") || env_set("SOPS_AGE_KEY_FILE")
}

fn env_set(name: &str) -> bool {
    std::env::var_os(name).is_some_and(|v| !v.is_empty())
}

/// Base user config directory: `$XDG_CONFIG_HOME`, else `$HOME/.config`, else `.config`.
fn xdg_config_home() -> PathBuf {
    std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .unwrap_or_else(|| PathBuf::from(".config"))
}

/// Directory for keyko's user-local configuration and personal key (`~/.config/keyko`).
pub fn user_config_dir() -> PathBuf {
    xdg_config_home().join("keyko")
}

/// User-local configuration file (`~/.config/keyko/config.toml`), never tracked in git.
pub fn user_config_file() -> PathBuf {
    user_config_dir().join("config.toml")
}

/// Auto-cached public keys derived from `key_cmd` (`~/.config/keyko/key_cmd.pub`).
pub fn key_cmd_pub_cache_file() -> PathBuf {
    user_config_dir().join("key_cmd.pub")
}

/// Expands a leading `~` or `~/` using `$HOME`.
fn expand_tilde(raw: &str) -> PathBuf {
    if raw == "~" {
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            return PathBuf::from(home);
        }
    } else if let Some(rest) = raw.strip_prefix("~/")
        && let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty())
    {
        return PathBuf::from(home).join(rest);
    }
    PathBuf::from(raw)
}

/// External command that outputs age private key(s) on stdout.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum KeyCmd {
    Shell(String),
    Argv(Vec<String>),
}

impl KeyCmd {
    pub fn validate(&self) -> Result<()> {
        match self {
            KeyCmd::Shell(s) if s.trim().is_empty() => fail("key_cmd cannot be empty"),
            KeyCmd::Argv(args) if args.is_empty() || args[0].trim().is_empty() => {
                fail("key_cmd cannot be empty")
            }
            _ => Ok(()),
        }
    }

    pub fn canonical_hash(&self) -> String {
        let mut hasher = Sha256::new();
        match self {
            KeyCmd::Shell(s) => {
                hasher.update(b"shell\0");
                hasher.update(s.as_bytes());
            }
            KeyCmd::Argv(args) => {
                hasher.update(b"argv\0");
                for arg in args {
                    hasher.update(arg.as_bytes());
                    hasher.update(b"\0");
                }
            }
        }
        hex::encode(hasher.finalize())
    }

    fn execute(&self) -> Result<(Vec<Zeroizing<String>>, Vec<String>)> {
        self.validate()?;
        let mut cmd = match self {
            KeyCmd::Argv(args) => {
                let mut c = Command::new(&args[0]);
                c.args(&args[1..]);
                c
            }
            KeyCmd::Shell(script) => {
                let mut c = Command::new("sh");
                c.args(["-c", script]);
                c
            }
        };
        cmd.env_remove("KEYKO_PASSPHRASE")
            .env_remove("TIERKEY_PASSPHRASE")
            .stdin(if is_agent() {
                Stdio::null()
            } else {
                Stdio::inherit()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        let output = cmd
            .output()
            .map_err(|e| format!("cannot run key_cmd: {e}"))?;
        let mut stdout_bytes = Zeroizing::new(output.stdout);
        if !output.status.success() {
            return fail(format!("key_cmd failed ({})", output.status));
        }
        let text = match String::from_utf8(std::mem::take(&mut *stdout_bytes)) {
            Ok(s) => Zeroizing::new(s),
            Err(e) => {
                let mut bad = e.into_bytes();
                bad.zeroize();
                return fail("key_cmd returned non-UTF-8 output");
            }
        };
        let (private, public) = parse_key_pairs(&text);
        if private.is_empty() {
            return fail("key_cmd produced no valid age secret key");
        }
        let _ = write_key_cmd_pub_cache(self, &public);
        Ok((private, public))
    }
}

/// User-local configuration loaded from `~/.config/keyko/config.toml`.
#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct UserConfig {
    /// Command that outputs the user's age private key(s) on stdout.
    #[serde(default)]
    pub key_cmd: Option<KeyCmd>,
    /// Dedicated age key file used when running inside a coding agent (e.g. a dev-only key).
    #[serde(default)]
    pub agent_key_file: Option<String>,
    /// Allow coding agents to invoke `key_cmd` (default: false).
    #[serde(default)]
    pub allow_agent_key_cmd: bool,
}

impl UserConfig {
    pub fn load() -> Result<UserConfig> {
        Self::load_from(&user_config_file())
    }

    pub fn load_from(path: &Path) -> Result<UserConfig> {
        let meta = match std::fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(UserConfig::default()),
            Err(e) => return fail(format!("cannot inspect {}: {e}", path.display())),
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return fail(format!(
                "{} must be a regular file (not a symlink)",
                path.display()
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o022 != 0 {
                return fail(format!(
                    "{} has unsafe permissions {:04o} (writable by group or others); run: chmod 600 {}",
                    path.display(),
                    mode,
                    shell_quote(&path.display().to_string())
                ));
            }
        }
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let cfg: UserConfig =
            toml::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        if let Some(cmd) = &cfg.key_cmd {
            cmd.validate()?;
        }
        if let Some(agent_file) = &cfg.agent_key_file
            && agent_file.trim().is_empty()
        {
            return fail(format!(
                "{}: agent_key_file cannot be empty",
                path.display()
            ));
        }
        Ok(cfg)
    }

    pub fn agent_key_path(&self) -> Option<PathBuf> {
        self.agent_key_file
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(expand_tilde)
    }
}

/// Sets `key_cmd` in `~/.config/keyko/config.toml` as a shell command, keeping the rest of the
/// file. Refuses when it already has one. The file is written atomically with mode 0600.
pub fn save_key_cmd(script: &str) -> Result<PathBuf> {
    let path = user_config_file();
    if UserConfig::load_from(&path)?.key_cmd.is_some() {
        return fail(format!(
            "{} already sets key_cmd; edit it there instead",
            path.display()
        ));
    }
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return fail(format!("cannot read {}: {e}", path.display())),
    };
    let mut doc: toml_edit::DocumentMut = text
        .parse()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    doc["key_cmd"] = toml_edit::value(script);
    let dir = path
        .parent()
        .ok_or_else(|| format!("{} has no parent directory", path.display()))?;
    if !dir.exists() {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).ok();
    }
    let mut tmp = tempfile::NamedTempFile::new_in(dir)
        .map_err(|e| format!("cannot write in {}: {e}", dir.display()))?;
    tmp.write_all(doc.to_string().as_bytes())
        .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    tmp.persist(&path)
        .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    Ok(path)
}

/// Reads cached public keys for `cmd` from `~/.config/keyko/key_cmd.pub`, only if the stored
/// SHA-256 matches `cmd.canonical_hash()`.
pub fn read_key_cmd_pub_cache(cmd: &KeyCmd) -> Option<Vec<String>> {
    read_key_cmd_pub_cache_from(&key_cmd_pub_cache_file(), cmd)
}

fn read_key_cmd_pub_cache_from(path: &Path, cmd: &KeyCmd) -> Option<Vec<String>> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return None;
    }
    let text = std::fs::read_to_string(path).ok()?;
    let want_hash = cmd.canonical_hash();
    let mut hash_matches = false;
    let mut public = Vec::new();
    for line in text.lines().map(str::trim) {
        if let Some(hash) = line.strip_prefix("# sha256:") {
            if hash.trim() == want_hash {
                hash_matches = true;
            }
        } else if !line.is_empty() && !line.starts_with('#') && is_public_key(line) {
            public.push(line.to_string());
        }
    }
    (hash_matches && !public.is_empty()).then_some(public)
}

fn write_key_cmd_pub_cache(cmd: &KeyCmd, public: &[String]) -> Result<()> {
    write_key_cmd_pub_cache_to(&key_cmd_pub_cache_file(), cmd, public)
}

fn write_key_cmd_pub_cache_to(path: &Path, cmd: &KeyCmd, public: &[String]) -> Result<()> {
    if public.is_empty() {
        return Ok(());
    }
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return fail(format!(
            "{} is a symlink; refusing to overwrite",
            path.display()
        ));
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !parent.exists() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }
    let content = format!(
        "# keyko key_cmd public key cache (auto-generated)\n# sha256: {}\n{}\n",
        cmd.canonical_hash(),
        public.join("\n")
    );
    let mut tmp = tempfile::Builder::new()
        .prefix(".keyko-pub-cache-")
        .tempfile_in(parent)
        .map_err(|e| format!("cannot create temporary file in {}: {e}", parent.display()))?;
    tmp.write_all(content.as_bytes())
        .and_then(|_| tmp.as_file().sync_all())
        .map_err(|e| format!("cannot write {}: {e}", tmp.path().display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("cannot set permissions on {}: {e}", tmp.path().display()))?;
    }
    tmp.persist(path)
        .map_err(|e| format!("cannot write {}: {}", path.display(), e.error))?;
    Ok(())
}

/// Active source of the caller's personal age key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PersonalKeySource {
    /// Dedicated key file used when running inside a coding agent.
    AgentFile(PathBuf),
    /// Key file (`KEYKO_KEY_FILE` or default `~/.config/keyko/key.txt`).
    File(PathBuf),
    /// External command (`KEYKO_KEY_CMD` or `key_cmd` in `~/.config/keyko/config.toml`).
    Command { cmd: KeyCmd, allow_agent: bool },
}

/// Resolves where the caller's personal key comes from:
/// 1. `KEYKO_AGENT_KEY_FILE` (only when `agent` is true)
/// 2. `KEYKO_KEY_FILE` (explicit per-invocation override)
/// 3. `KEYKO_KEY_CMD` (explicit per-invocation override)
/// 4. `agent_key_file` in `~/.config/keyko/config.toml` (only when `agent` is true)
/// 5. `key_cmd` in `~/.config/keyko/config.toml`
/// 6. Default `~/.config/keyko/key.txt` (with legacy `tierkey/key.txt` fallback)
pub fn resolve_personal_key_source(agent: bool) -> Result<PersonalKeySource> {
    if agent && let Some(file) = std::env::var_os("KEYKO_AGENT_KEY_FILE").filter(|v| !v.is_empty())
    {
        return Ok(PersonalKeySource::AgentFile(PathBuf::from(file)));
    }
    if let Some(file) = std::env::var_os("KEYKO_KEY_FILE").filter(|v| !v.is_empty()) {
        return Ok(PersonalKeySource::File(PathBuf::from(file)));
    }
    let user_cfg = UserConfig::load()?;
    if let Some(cmd_str) = std::env::var_os("KEYKO_KEY_CMD")
        .and_then(|v| v.into_string().ok())
        .filter(|v| !v.trim().is_empty())
    {
        let cmd = KeyCmd::Shell(cmd_str);
        cmd.validate()?;
        return Ok(PersonalKeySource::Command {
            cmd,
            allow_agent: user_cfg.allow_agent_key_cmd,
        });
    }
    if agent && let Some(path) = user_cfg.agent_key_path() {
        return Ok(PersonalKeySource::AgentFile(path));
    }
    if let Some(cmd) = user_cfg.key_cmd {
        return Ok(PersonalKeySource::Command {
            cmd,
            allow_agent: user_cfg.allow_agent_key_cmd,
        });
    }
    Ok(PersonalKeySource::File(personal_key_file()))
}

/// Human-readable description of the active personal key source for error messages.
pub fn personal_key_label(agent: bool) -> String {
    match resolve_personal_key_source(agent) {
        Ok(PersonalKeySource::AgentFile(p) | PersonalKeySource::File(p)) => p.display().to_string(),
        Ok(PersonalKeySource::Command { .. }) => "key_cmd".to_string(),
        Err(_) => personal_key_file().display().to_string(),
    }
}

/// Your own key: KEYKO_KEY_FILE, else `keyko/key.txt` in the user's config directory
/// (`$XDG_CONFIG_HOME`, else `~/.config`). One key per person, for every project. A key made
/// before the rename, at `tierkey/key.txt`, is used while there is none at the new path.
pub fn personal_key_file() -> PathBuf {
    if let Some(file) = std::env::var_os("KEYKO_KEY_FILE").filter(|v| !v.is_empty()) {
        return PathBuf::from(file);
    }
    let config = xdg_config_home();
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
    fail_code(
        "PASSPHRASE_REQUIRED",
        "key file is passphrase-protected; run in a terminal or set KEYKO_PASSPHRASE",
    )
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

#[derive(Clone)]
enum KeySource {
    File(PathBuf),
    Command { cmd: KeyCmd, allow_agent: bool },
}

/// The age identities from a key file or `key_cmd`.
#[derive(Clone)]
pub struct KeyFile {
    source: KeySource,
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
                    source: KeySource::File(path.to_path_buf()),
                    private: None,
                    public,
                }));
            }
            if is_agent() {
                return Err(Error::new(
                    "AGENT_REFUSED",
                    format!(
                        "your key file {} is passphrase-protected; agents cannot unlock it — ask the user to run it: {}",
                        path.display(),
                        this_command()
                    ),
                )
                .with_action(this_command()));
            }
            let pass = read_passphrase(&format!("Passphrase for {}: ", path.display()))?;
            let plain = decrypt_passphrase(&text, &pass)?;
            let (private, public) = parse_key_pairs(&plain);
            return Ok((!private.is_empty()).then(|| KeyFile {
                source: KeySource::File(path.to_path_buf()),
                private: Some(private),
                public,
            }));
        }
        let (private, public) = parse_key_pairs(&text);
        Ok((!private.is_empty()).then(|| KeyFile {
            source: KeySource::File(path.to_path_buf()),
            private: Some(private),
            public,
        }))
    }

    /// Resolves a command-backed key: uses the auto-cached `key_cmd.pub` when available so
    /// read-only/metadata commands never invoke `key_cmd`, otherwise runs `key_cmd` (unless blocked
    /// in agent mode).
    pub fn try_read_command(cmd: &KeyCmd, allow_agent: bool) -> Result<KeyFile> {
        if let Some(public) = read_key_cmd_pub_cache(cmd) {
            return Ok(KeyFile {
                source: KeySource::Command {
                    cmd: cmd.clone(),
                    allow_agent,
                },
                private: None,
                public,
            });
        }
        if is_agent() && !allow_agent {
            return fail(format!(
                "your key is provided by key_cmd and has no cached public key yet; run `keyko whoami` once as a user, or configure agent_key_file / allow_agent_key_cmd in {} — ask the user to run it: {}",
                user_config_file().display(),
                this_command()
            ));
        }
        let (private, public) = cmd.execute()?;
        Ok(KeyFile {
            source: KeySource::Command {
                cmd: cmd.clone(),
                allow_agent,
            },
            private: Some(private),
            public,
        })
    }

    fn unlock_key(&self) -> UnlockKey {
        match &self.source {
            KeySource::File(p) => UnlockKey::File(p.clone()),
            KeySource::Command { cmd, .. } => UnlockKey::Command(cmd.canonical_hash()),
        }
    }

    pub fn is_path(&self, path: &Path) -> bool {
        matches!(&self.source, KeySource::File(p) if p == path)
    }

    pub fn private_keys(&self) -> Result<Vec<Zeroizing<String>>> {
        if let Some(keys) = &self.private {
            return Ok(keys.clone());
        }
        match &self.source {
            KeySource::File(path) => {
                if is_agent() {
                    return Err(Error::new(
                        "AGENT_REFUSED",
                        format!(
                            "your key file {} is passphrase-protected; agents cannot unlock it — ask the user to run it: {}",
                            path.display(),
                            this_command()
                        ),
                    )
                    .with_action(this_command()));
                }
                let text = std::fs::read_to_string(path)
                    .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
                let pass = read_passphrase(&format!("Passphrase for {}: ", path.display()))?;
                let plain = decrypt_passphrase(&text, &pass)?;
                let (private, _) = parse_key_pairs(&plain);
                if private.is_empty() {
                    return fail(format!("{} holds no age key", path.display()));
                }
                Ok(private)
            }
            KeySource::Command { cmd, allow_agent } => {
                if is_agent() && !allow_agent {
                    return Err(Error::new(
                        "AGENT_REFUSED",
                        format!(
                            "your key is provided by key_cmd; agents cannot invoke it by default (configure agent_key_file or allow_agent_key_cmd = true in {}) — ask the user to run it: {}",
                            user_config_file().display(),
                            this_command()
                        ),
                    )
                    .with_action(this_command()));
                }
                let (private, _) = cmd.execute()?;
                Ok(private)
            }
        }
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
    /// Key sources to hand to sops: your own (`key.txt`, `key_cmd`, or `agent_key_file`), and
    /// `.age/key.txt` when it is a person's key.
    pub files: Vec<KeyFile>,
    /// Who you are in `[people]`, and with which key.
    pub person: Option<(String, String)>,
    /// Under an agent: your key is a break-glass key, which agents do not use by default.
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

thread_local! {
    static COMMAND: RefCell<Option<String>> = const { RefCell::new(None) };
}

/// Makes `this_command` on this thread the command that does the same as an agent's request.
pub fn set_this_command(command: String) {
    COMMAND.set(Some(command));
}

/// A command line to repeat, for error messages: `keyko run production/api -- ./deploy.sh`.
/// Leaves out keyko's own `--json`, which the person who runs it does not need.
pub fn this_command() -> String {
    if let Some(command) = COMMAND.with_borrow(Clone::clone) {
        return command;
    }
    let mut own = true;
    std::iter::once("keyko".to_string())
        .chain(std::env::args().skip(1).filter_map(|a| {
            if a == "--" {
                own = false;
            }
            (!(own && a == "--json")).then(|| shell_quote(&a))
        }))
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
            approved: BTreeSet::new(),
            fetched: RefCell::new(BTreeMap::new()),
            unlocked: RefCell::new(BTreeMap::new()),
            mine_cache: RefCell::new(None),
        }
    }

    /// Keys for what the user allows an agent to do, opened with the user's own key as if they ran
    /// the command. The break-glass key stays under `[agents].allow_break_glass`.
    pub fn approved(project: &'a Project, levels: BTreeSet<String>) -> Keys<'a> {
        Keys {
            approved: levels,
            ..Keys::new(project)
        }
    }

    /// Whether to look for the agent's key instead of the user's own.
    fn agent_key(&self) -> bool {
        self.agent && self.approved.is_empty()
    }

    /// Fails when these levels would not open even if the user allowed it, so keyko never
    /// asks them in vain. Runs no `key_cmd` and does not contact the key server.
    pub fn can_open(&self, levels: &BTreeSet<String>) -> Result<()> {
        if let PersonalKeySource::Command { cmd, .. } =
            resolve_personal_key_source(self.agent_key())?
            && read_key_cmd_pub_cache(&cmd).is_none()
        {
            return Ok(());
        }
        let config = &self.project.config;
        let mine = self.try_mine()?;
        let person = mine.person.as_ref().and_then(|(n, _)| config.people.get(n));
        for level in levels {
            if person.is_some_and(|p| p.levels.contains(level)) {
                for f in &mine.files {
                    if f.private.is_none() && matches!(f.source, KeySource::File(_)) {
                        // Locked: this says why, since an agent cannot unlock it.
                        f.private_keys()?;
                    }
                }
            } else if !(config.is_shared(level) && self.server().is_some())
                && !(config.agents.allow_break_glass && self.break_glass_file().is_file())
            {
                return Err(self.no_access(&mine, level));
            }
        }
        Ok(())
    }

    fn unlock_file(&self, file: &KeyFile) -> Result<Vec<Zeroizing<String>>> {
        let key = file.unlock_key();
        if let Some(cached) = self.unlocked.borrow().get(&key) {
            return Ok(cached.clone());
        }
        let keys = file.private_keys()?;
        self.unlocked.borrow_mut().insert(key, keys.clone());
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

    /// Your personal key (`key.txt`, `key_cmd`, or `agent_key_file`), and `.age/key.txt` when the
    /// config lists its key under `[people]` (as in projects that kept one key per person there).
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
        let primary = match resolve_personal_key_source(self.agent_key())? {
            PersonalKeySource::AgentFile(path) | PersonalKeySource::File(path) => {
                KeyFile::try_read(&path)?
            }
            PersonalKeySource::Command { cmd, allow_agent } => {
                let allow_agent = allow_agent || !self.approved.is_empty();
                Some(KeyFile::try_read_command(&cmd, allow_agent)?)
            }
        };
        if let Some(file) = primary {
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
        if key_in_environment() {
            return Ok(KeyEnv::Inherit);
        }
        if levels.is_empty() {
            return Ok(KeyEnv::None);
        }
        let config = &self.project.config;
        if self.agent
            && let Some(level) = levels
                .iter()
                .find(|l| !config.agents.allows_level(l) && !self.approved.contains(*l))
        {
            return Err(Error::new(
                "AGENT_REFUSED",
                format!(
                    "agents can only open {} files, and this needs level {level}; \
                     ask the user to run it: {}",
                    config.agents.allowed_files_desc(),
                    this_command()
                ),
            )
            .with_action(this_command()));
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
            && mine.files.iter().all(|f| !f.is_path(&break_glass))
            && break_glass.metadata().is_ok_and(|m| m.len() > 0);
        let mut use_break_glass = with_break_glass && has_break_glass;
        let (shared, personal): (BTreeSet<String>, BTreeSet<String>) =
            missing.into_iter().partition(|l| config.is_shared(l));
        if let Some(level) = personal.first() {
            if !has_break_glass {
                return Err(self.no_access(&mine, level));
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
                    return Err(self.no_access(&mine, shared.first().unwrap()));
                }
                None if self.agent => {
                    return Err(Error::new(
                        "NO_PERSONAL_KEY",
                        format!(
                            "agents need the key server or a personal key for {}, \
                             and this project has no key server; run: keyko join",
                            config.agents.levels_summary()
                        ),
                    )
                    .with_action("keyko join"));
                }
                None => {
                    return Err(Error::new(
                        "NO_PERSONAL_KEY",
                        format!(
                            "this project has no key server and there is no break-glass key at {}; \
                             to open files with your own key, run: {}",
                            break_glass.display(),
                            self.project.join_hint()
                        ),
                    )
                    .with_action("keyko join"));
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
    pub fn no_access(&self, mine: &Mine, level: &str) -> Error {
        let project = &self.project.config.project;
        let key_desc = personal_key_label(self.agent_key());
        if mine.blocked_break_glass {
            return Error::new(
                "AGENT_REFUSED",
                format!(
                    "your key file {key_desc} holds a break-glass key, which agents do not use by default; give the agent \
                     a personal key with level {level} (keyko join, with KEYKO_KEY_FILE set to a new file)"
                ),
            );
        }
        match (&mine.person, mine.public()) {
            (Some((name, _)), _) => {
                let fix = format!("keyko people add {name} --levels {level}");
                Error::new(
                    "LEVEL_DENIED",
                    format!(
                        "{name} does not have level {level} of {project}; ask a maintainer to run: {fix}"
                    ),
                )
                .with_action(fix)
            }
            (None, Some(public)) => {
                let fix = format!(
                    "keyko people add {} {public} --levels {level}",
                    suggested_name()
                );
                Error::new(
                    "NOT_IN_PEOPLE",
                    format!(
                        "your key is not in [people] of secrets/config.toml; ask a maintainer to run: {fix}"
                    ),
                )
                .with_action(fix)
            }
            (None, None) => Error::new(
                "NO_PERSONAL_KEY",
                format!(
                    "level {level} of {project} opens with personal keys, and you have none at {key_desc}; run: {}",
                    self.project.join_hint()
                ),
            )
            .with_action("keyko join"),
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
        .map_err(|e| format!("the key server sent an unexpected answer: {e}").into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_config_parses_argv_and_shell_key_cmd_and_rejects_unsafe_perms() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");

        // Missing config returns default.
        assert_eq!(UserConfig::load_from(&path).unwrap(), UserConfig::default());

        // Argv key_cmd + agent_key_file.
        std::fs::write(
            &path,
            "key_cmd = [\"op\", \"read\", \"op://Private/keyko/key\"]\nagent_key_file = \"~/agent.txt\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let cfg = UserConfig::load_from(&path).unwrap();
        assert_eq!(
            cfg.key_cmd,
            Some(KeyCmd::Argv(vec![
                "op".into(),
                "read".into(),
                "op://Private/keyko/key".into()
            ]))
        );
        assert_eq!(cfg.agent_key_file.as_deref(), Some("~/agent.txt"));
        assert!(!cfg.allow_agent_key_cmd);

        // Shell string key_cmd.
        std::fs::write(&path, "key_cmd = \"op read 'op://Private/keyko/key'\"\n").unwrap();
        let cfg = UserConfig::load_from(&path).unwrap();
        assert_eq!(
            cfg.key_cmd,
            Some(KeyCmd::Shell("op read 'op://Private/keyko/key'".into()))
        );

        // Empty key_cmd is rejected.
        std::fs::write(&path, "key_cmd = \"   \"\n").unwrap();
        assert!(UserConfig::load_from(&path).unwrap_err().contains("empty"));

        // Unknown fields are rejected.
        std::fs::write(&path, "bogus = true\n").unwrap();
        assert!(UserConfig::load_from(&path).is_err());

        // Group/world-writable config.toml is rejected fail-closed.
        std::fs::write(&path, "key_cmd = [\"op\", \"read\", \"x\"]\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o664)).unwrap();
        assert!(
            UserConfig::load_from(&path)
                .unwrap_err()
                .contains("unsafe permissions")
        );

        // Symlink config.toml is rejected.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = dir.path().join("link.toml");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(
            UserConfig::load_from(&link)
                .unwrap_err()
                .contains("regular file")
        );
    }

    #[test]
    fn key_cmd_pub_cache_validates_command_hash() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("key_cmd.pub");
        let cmd_a = KeyCmd::Argv(vec!["op".into(), "read".into(), "a".into()]);
        let cmd_b = KeyCmd::Argv(vec!["op".into(), "read".into(), "b".into()]);
        let (_, pub_key) = keyko_core::generate_key();

        assert!(read_key_cmd_pub_cache_from(&cache, &cmd_a).is_none());
        write_key_cmd_pub_cache_to(&cache, &cmd_a, std::slice::from_ref(&pub_key)).unwrap();
        assert_eq!(
            read_key_cmd_pub_cache_from(&cache, &cmd_a),
            Some(vec![pub_key])
        );
        // Changing key_cmd invalidates the cached public key.
        assert!(read_key_cmd_pub_cache_from(&cache, &cmd_b).is_none());
    }
}
