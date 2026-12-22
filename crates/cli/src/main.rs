//! keyko: encrypted secrets in git with SOPS + age, shared with your team. Each person opens them
//! with their own key or with level keys from a key server on the tailnet. No subcommand prints a
//! secret value.

mod approval;
mod audit;
mod commands;
mod config;
mod dns;
mod dokploy;
mod dotenv;
mod http;
mod keys;
mod output;
mod sops;

use clap::{Parser, Subcommand};

/// An error: a message for people and, for `--json`, a stable code and the command that fixes
/// it. The codes are listed in docs/commands.md; never rename one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    /// `ERROR` when nothing more specific applies.
    pub code: &'static str,
    pub message: String,
    /// A command that fixes it, when there is one.
    pub action: Option<String>,
}

/// The code of an error already reported (as text or JSON), which `main` does not print again.
pub const REPORTED: &str = "REPORTED";

impl Error {
    pub fn new(code: &'static str, message: impl Into<String>) -> Error {
        Error {
            code,
            message: message.into(),
            action: None,
        }
    }

    pub fn with_action(mut self, action: impl Into<String>) -> Error {
        self.action = Some(action.into());
        self
    }

    /// Gives an uncoded error a code, keeping a more specific one.
    pub fn or_code(mut self, code: &'static str) -> Error {
        if self.code == "ERROR" {
            self.code = code;
        }
        self
    }

    /// An error whose output was already printed.
    pub fn reported() -> Error {
        Error::new(REPORTED, "")
    }

    /// Whether the message contains `text`, as tests check.
    #[cfg(test)]
    pub fn contains(&self, text: &str) -> bool {
        self.message.contains(text)
    }
}

impl From<String> for Error {
    fn from(message: String) -> Self {
        Error::new("ERROR", message)
    }
}

impl From<&str> for Error {
    fn from(message: &str) -> Self {
        Error::new("ERROR", message)
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

pub type Result<T> = std::result::Result<T, Error>;

pub fn fail<T>(message: impl Into<String>) -> Result<T> {
    Err(Error::from(message.into()))
}

/// Fails with a stable code (see `Error`).
pub fn fail_code<T>(code: &'static str, message: impl Into<String>) -> Result<T> {
    Err(Error::new(code, message))
}

pub fn warn(message: &str) {
    eprintln!("keyko: {message}");
}

/// Lets `TIERKEY_*` variables, from before the rename, stand in for their `KEYKO_*` names.
fn adopt_old_env_names() {
    // SAFETY: called first thing in main, before any other thread exists.
    for (old, new) in unsafe { keyko_core::adopt_old_env_names() } {
        warn(&format!("{old} is now {new}; rename it"));
    }
}

pub fn info(message: &str) {
    eprintln!("keyko: {message}");
}

/// Secrets in git with SOPS + age. A target is `dev`, `<env>/<file>` (`production/api`), `auto`
/// (the `auto` file of the current branch's environment) or a path to a .env file under secrets/.
///
/// Keys: SOPS_AGE_KEY or SOPS_AGE_KEY_FILE when set (CI, Cloudflare Pages); else your own key
/// (`key_cmd` or `agent_key_file` in ~/.config/keyko/config.toml, KEYKO_KEY_FILE, or
/// ~/.config/keyko/key.txt) for the levels [people] gives you, and the level keys the key
/// server gives you for the rest, kept in memory; else the break-glass key file. Under coding
/// agents (KEYKO_AGENT, AI_AGENT, CLAUDECODE, CODEX_CI, etc.) only dev is opened by default,
/// configurable via [agents] in secrets/config.toml.
#[derive(Parser)]
#[command(version, about, long_about)]
struct Cli {
    /// Machine-readable output on stdout: `{"version":1,"ok":...,"data":...}` or, on failure,
    /// `"error":{"code","message","action"}`. For check, doctor, whoami, people, recovery, audit,
    /// and the errors of run.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Start a project: secrets/config.toml, with you as its first person.
    Init {
        /// Your name in [people] (default: from git's user.name).
        #[arg(long)]
        name: Option<String>,
        /// The project's name (default: the directory's).
        #[arg(long)]
        project: Option<String>,
    },
    /// Join a project: with an invite code from `people invite`, take the place it holds for
    /// you and push it; with a recovery code from `recovery setup`, get your key back on a new
    /// machine (nothing is committed); without either, create your key and print the command
    /// that adds you.
    Join {
        /// Your name in [people] (default: from git's user.name). An invite already names you,
        /// and a recovery code finds you.
        name: Option<String>,
        /// With an invite code: commit the change to secrets/ but do not push it.
        #[arg(long)]
        no_push: bool,
        /// Get your key from this shell command (a password manager, a keychain, anything that
        /// prints it) instead of asking: checks the key is in [people], then saves it as key_cmd
        /// in ~/.config/keyko/config.toml.
        #[arg(long, value_name = "CMD", conflicts_with = "no_push")]
        key_cmd: Option<String>,
    },
    /// The people who open files with their own key: list, add, remove.
    People {
        /// Print full public keys instead of shortening post-quantum keys.
        #[arg(long)]
        full: bool,
        #[command(subcommand)]
        cmd: Option<PeopleCmd>,
    },
    /// Your personal key, encrypted with a recovery code in secrets/recovery/, so a new machine
    /// gets it back without another machine or a teammate. Without a subcommand: who has one.
    Recovery {
        #[command(subcommand)]
        cmd: Option<RecoveryCmd>,
    },
    /// Run a command with a file's secrets in its environment, and nowhere else.
    Run {
        target: String,
        /// When the file does not exist, run the command without it.
        #[arg(long)]
        optional: bool,
        #[arg(
            trailing_var_arg = true,
            allow_hyphen_values = true,
            required = true,
            value_name = "CMD"
        )]
        cmd: Vec<String>,
    },
    /// The environment a branch deploys to (the current branch by default).
    Env { branch: Option<String> },
    /// Key names of a file, without decrypting.
    Names { target: String },
    /// Set a value: prompted (hidden), read from stdin, or random.
    Set {
        target: String,
        name: String,
        /// A random hex value of this many bytes (at least 16).
        #[arg(long, value_name = "BYTES")]
        random: Option<usize>,
    },
    /// Remove a key.
    Unset { target: String, name: String },
    /// Open the decrypted file in $EDITOR (people only by default).
    Edit { target: String },
    /// Every file encrypted for its recipients, every environment mapped. Needs no key.
    Check {
        /// Also compare key names with Dokploy.
        #[arg(long)]
        remote: bool,
        /// Fail when any legacy X25519 key is configured or present in a file.
        #[arg(long)]
        strict: bool,
    },
    /// The age public keys that can open each file.
    Recipients {
        target: Option<String>,
        /// Print full public keys instead of shortening post-quantum keys.
        #[arg(long)]
        full: bool,
    },
    /// Regenerate secrets/.sops.yaml and re-encrypt every file for its recipients.
    Rekey {
        /// Also rotate each file's AES-256-GCM data key.
        #[arg(long)]
        rotate: bool,
    },
    /// Rekey without a removed key, with new data keys, and list what it could read.
    Revoke { public_key: String },
    /// Re-sign a file after resolving a git conflict by hand.
    MergeFix { target: String },
    /// Save a file as its Dokploy application's environment.
    Sync {
        target: String,
        /// Show which names would change; save nothing.
        #[arg(long)]
        dry_run: bool,
        /// Do not ask before saving.
        #[arg(long)]
        yes: bool,
        /// Redeploy the application after saving.
        #[arg(long)]
        deploy: bool,
    },
    /// Rotate one key at a time in a `name=key,...` list.
    #[command(subcommand)]
    Pair(PairCmd),
    /// Create a break-glass key file, or with --level a new level key.
    Keygen {
        /// Create this level: its public key goes into secrets/config.toml, its private key to
        /// the key server's Dokploy service or --out.
        #[arg(long)]
        level: Option<String>,
        /// Write the private key to this new file (mode 0600) instead.
        #[arg(long)]
        out: Option<std::path::PathBuf>,
        /// Redeploy the key server after saving a level key to it.
        #[arg(long)]
        deploy: bool,
        #[arg(long)]
        yes: bool,
        /// Upgrade your personal key to post-quantum hybrid (keeping any legacy key below it).
        #[arg(long, conflicts_with_all = ["level", "out", "deploy", "yes", "lock", "unlock", "passphrase"])]
        upgrade: bool,
        /// Encrypt a key file with a passphrase (`--out`, or your personal key file).
        #[arg(long, conflicts_with_all = ["level", "deploy", "yes", "upgrade", "unlock", "passphrase"])]
        lock: bool,
        /// Decrypt a passphrase-protected key file back to plaintext (`--out`, or your personal key file).
        #[arg(long, conflicts_with_all = ["level", "deploy", "yes", "upgrade", "lock", "passphrase"])]
        unlock: bool,
        /// Protect a newly created break-glass key file with a passphrase.
        #[arg(long, conflicts_with_all = ["level", "deploy", "yes", "upgrade", "lock", "unlock"])]
        passphrase: bool,
    },
    /// Replace a level's key: new key pair, files re-encrypted with new data keys.
    RotateLevel {
        level: String,
        /// Write the new private key to this new file (mode 0600) instead of Dokploy.
        #[arg(long)]
        out: Option<std::path::PathBuf>,
        /// Redeploy the key server after saving the new key to it.
        #[arg(long)]
        deploy: bool,
        #[arg(long)]
        yes: bool,
    },
    /// Who you are in [people], and who the key server sees you as and which levels it gives you.
    Whoami,
    /// What keyko sees here and what to do about each problem: tools, project, your key, access
    /// per level, agent mode, recovery and `check`. Read-only and offline: it never contacts the
    /// key server, unlocks a key file or runs key_cmd.
    Doctor,
    /// Serve coding agents over MCP (stdio), so they can ask you, in their own interface, for what
    /// `[agents]` does not allow. Your agent starts it: `claude mcp add keyko -- keyko mcp`.
    Mcp,
    /// Install a git pre-commit hook that runs `keyko check` when `secrets/` changes.
    InstallHook {
        /// Replace an existing pre-commit hook that was not created by keyko.
        #[arg(long)]
        force: bool,
    },
    /// Check known vulnerabilities (OSV.dev), available updates, and local cryptographic hygiene.
    Audit {
        /// Skip network checks (OSV.dev and GitHub Releases) and run local hygiene checks only.
        #[arg(long)]
        offline: bool,
        /// Treat warnings (upstream advisories, legacy keys, outdated versions, aged secrets) as failures.
        #[arg(long)]
        strict: bool,
        /// Bypass the 1-hour local advisory and release cache.
        #[arg(long)]
        no_cache: bool,
    },
}

#[derive(Subcommand)]
enum PeopleCmd {
    /// Each person, their levels and key (the default).
    List {
        /// Print full public keys instead of shortening post-quantum keys.
        #[arg(long)]
        full: bool,
    },
    /// Add someone, give them more levels, or replace their key; re-encrypts their files.
    Add {
        name: String,
        /// Their age public key (from `keyko join`). Optional when they are already listed.
        key: Option<String>,
        /// Levels to give them, comma-separated (default: dev, for someone new).
        #[arg(long, alias = "level", value_delimiter = ',')]
        levels: Vec<String>,
    },
    /// Add someone before they have a key: commits and pushes secrets/, and prints a one-time
    /// code they give to `keyko join`.
    Invite {
        name: String,
        /// Levels to give them, comma-separated (default: dev).
        #[arg(long, alias = "level", value_delimiter = ',')]
        levels: Vec<String>,
        /// Allow levels other than dev: until it is used, the code opens them.
        #[arg(long)]
        any_level: bool,
        /// Commit the change to secrets/ but do not push it.
        #[arg(long)]
        no_push: bool,
    },
    /// Remove someone, or only some of their levels; gives their files new data keys.
    Remove {
        name: String,
        /// Only take these levels, comma-separated.
        #[arg(long, alias = "level", value_delimiter = ',')]
        levels: Vec<String>,
    },
}

#[derive(Subcommand)]
enum RecoveryCmd {
    /// Encrypt your key with a new recovery code (or one from another project) into
    /// secrets/recovery/<you>.age; commits and pushes secrets/.
    Setup {
        /// Commit the change to secrets/ but do not push it.
        #[arg(long)]
        no_push: bool,
    },
    /// Check a recovery code against a recovery file and its person's key; changes nothing.
    Verify {
        /// Whose recovery file (default: yours).
        name: Option<String>,
    },
    /// Replace your recovery file with one for a new code; commits and pushes secrets/.
    Rotate {
        /// Commit the change to secrets/ but do not push it.
        #[arg(long)]
        no_push: bool,
    },
    /// Delete a recovery file (default: yours); commits and pushes secrets/.
    Remove {
        name: Option<String>,
        /// Commit the change to secrets/ but do not push it.
        #[arg(long)]
        no_push: bool,
    },
}

#[derive(Subcommand)]
enum PairCmd {
    /// The names in the list.
    List { target: String, list: String },
    /// Add a new random key, and set it in each `<target>:VAR` too.
    Add {
        target: String,
        list: String,
        name: String,
        #[arg(value_name = "TARGET:VAR")]
        also: Vec<String>,
    },
    /// Remove a key; the last one cannot be removed.
    Remove {
        target: String,
        list: String,
        name: String,
    },
}

fn main() {
    adopt_old_env_names();
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(e)
            if std::env::args().any(|a| a == "--json")
                && !matches!(
                    e.kind(),
                    clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
                ) =>
        {
            let text = e.render().to_string();
            let first = text.lines().next().unwrap_or("invalid arguments");
            output::print_error(&Error::new(
                "USAGE",
                first.trim_start_matches("error: ").to_string(),
            ));
            std::process::exit(2);
        }
        Err(e) => e.exit(),
    };
    output::set_json(cli.json);
    if let Err(err) = commands::dispatch(cli.command) {
        if err.code != REPORTED {
            if output::json() {
                output::print_error(&err);
            } else if !err.message.is_empty() {
                eprintln!("keyko: {}", err.message);
            }
        }
        std::process::exit(1);
    }
}
