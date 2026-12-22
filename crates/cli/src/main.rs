//! keyko: encrypted secrets in git, shared with your team. Built on SOPS and age. Each person opens
//! them with their own key, or with level keys from the experimental key server. No subcommand
//! prints a secret value.

mod approval;
mod audit;
mod commands;
mod config;
mod dns;
mod dokploy;
mod dotenv;
mod envfile;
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

/// Encrypted secrets in git, shared with your team.
///
/// A <TARGET> names a file in secrets/: `dev` is secrets/dev.env, `production/api` is
/// secrets/production/api.env, and `auto` is the file for the current branch.
///
/// Start with `keyko init` in a new project, or `keyko join` in an existing one. If something does
/// not work, run `keyko doctor`.
///
/// Documentation: https://github.com/pokedotdev/keyko
#[derive(Parser)]
#[command(version, about, long_about)]
struct Cli {
    /// Print JSON, for scripts and agents. For check, doctor, whoami, people, recovery, audit,
    /// import and the errors of run.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Start a project, with you in it.
    Init {
        /// Your name in the project (default: from git's user.name).
        #[arg(long)]
        name: Option<String>,
        /// The project's name (default: the directory's).
        #[arg(long)]
        project: Option<String>,
    },
    /// Join a project, or get your key on a new machine.
    ///
    /// With an invite code, it adds your key to the project, then commits and pushes secrets/. With
    /// a recovery code or a password manager, it gets the key you already have. With neither, it
    /// creates your key and prints the command that a teammate runs to add you.
    Join {
        /// Your name in the project (default: from git's user.name). Codes already know it.
        name: Option<String>,
        /// With an invite code: commit secrets/ but do not push.
        #[arg(long)]
        no_push: bool,
        /// Get your key from a command that prints it, such as a password manager, and remember
        /// the command in ~/.config/keyko/config.toml.
        #[arg(long, value_name = "CMD", conflicts_with = "no_push")]
        key_cmd: Option<String>,
    },
    /// List, invite, add or remove people.
    People {
        /// Print whole public keys.
        #[arg(long)]
        full: bool,
        #[command(subcommand)]
        cmd: Option<PeopleCmd>,
    },
    /// Manage your recovery code, which gets your key onto a new machine.
    ///
    /// Your key is stored in secrets/recovery/, encrypted with the code. Without a subcommand, it
    /// shows who has a recovery file.
    Recovery {
        #[command(subcommand)]
        cmd: Option<RecoveryCmd>,
    },
    /// Run a command with a file's values in its environment.
    Run {
        target: String,
        /// Run the command even if the file does not exist.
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
    /// Show the environment of a branch (default: the current one).
    Env { branch: Option<String> },
    /// List the names in a file. Needs no key.
    Names { target: String },
    /// Set a value: asks for it, hidden, or reads it from stdin.
    Set {
        target: String,
        name: String,
        /// Set this many random bytes, in hexadecimal (at least 16).
        #[arg(long, value_name = "BYTES")]
        random: Option<usize>,
    },
    /// Move the values of .env files into secrets/, encrypted. Shows names, never values.
    ///
    /// One file: keyko import .env --to dev
    ///
    /// Several at once: keyko import --plan, with a TOML plan on stdin. Each [[import]] has from
    /// and to, and optionally only, skip, literal, expand, overwrite and rename = { OLD = "NEW" }.
    ///
    /// It never changes or deletes the .env files.
    Import {
        /// The .env file, or - to read it from stdin.
        #[arg(requires = "to")]
        file: Option<String>,
        /// Where to import it, such as dev or production/api.
        #[arg(long, value_name = "TARGET", requires = "file")]
        to: Option<String>,
        /// Names to leave out, separated by commas.
        #[arg(long, value_name = "NAMES", value_delimiter = ',', requires = "file")]
        skip: Vec<String>,
        /// Names to keep exactly as written, with their $, # and backslashes.
        #[arg(long, value_name = "NAMES", value_delimiter = ',', requires = "file")]
        literal: Vec<String>,
        /// Names where $OTHER and backslashes are resolved, as a shell does.
        #[arg(long, value_name = "NAMES", value_delimiter = ',', requires = "file")]
        expand: Vec<String>,
        /// Names to replace if secrets/ has another value.
        #[arg(long, value_name = "NAMES", value_delimiter = ',', requires = "file")]
        overwrite: Vec<String>,
        /// Read a plan from stdin.
        #[arg(long, conflicts_with_all = ["file", "scan"])]
        plan: bool,
        /// List the .env files of the project and what they hold, without values.
        #[arg(long, conflicts_with_all = ["file", "dry_run", "yes"])]
        scan: bool,
        /// Show what would change, and change nothing.
        #[arg(long)]
        dry_run: bool,
        /// Do not ask before importing.
        #[arg(long)]
        yes: bool,
    },
    /// Remove a value.
    Unset { target: String, name: String },
    /// Open the decrypted file in $EDITOR.
    Edit { target: String },
    /// Check that every file is encrypted for the right people. Needs no key.
    Check {
        /// Also compare names with Dokploy.
        #[arg(long)]
        remote: bool,
        /// Also fail on old keys that are not post-quantum.
        #[arg(long)]
        strict: bool,
    },
    /// Show who can open each file.
    Recipients {
        target: Option<String>,
        /// Print whole public keys.
        #[arg(long)]
        full: bool,
    },
    /// Re-encrypt every file after you edit secrets/config.toml.
    Rekey {
        /// Also give every file a new encryption key.
        #[arg(long)]
        rotate: bool,
    },
    /// Finish removing a key you took out of secrets/config.toml, and list the values to rotate.
    Revoke { public_key: String },
    /// Repair a file after you resolve a git conflict in it.
    MergeFix { target: String },
    /// Save a file as the environment of its Dokploy application.
    Sync {
        target: String,
        /// Only show which names would change.
        #[arg(long)]
        dry_run: bool,
        /// Do not ask before saving.
        #[arg(long)]
        yes: bool,
        /// Redeploy the application after saving.
        #[arg(long)]
        deploy: bool,
    },
    /// Manage a value that holds several `name=key` pairs.
    #[command(subcommand)]
    Pair(PairCmd),
    /// Create a key for a machine or for emergencies, or protect or upgrade yours.
    Keygen {
        /// Experimental key server: create this level's key (docs/key-server.md).
        #[arg(long, hide = true)]
        level: Option<String>,
        /// The key file (default: .age/key.txt for a new key, or yours with --lock and --unlock).
        #[arg(long)]
        out: Option<std::path::PathBuf>,
        /// Redeploy the key server after saving a level key to it.
        #[arg(long, hide = true)]
        deploy: bool,
        #[arg(long, hide = true)]
        yes: bool,
        /// Upgrade your key to a post-quantum one. Keeps the old one for other projects.
        #[arg(long, conflicts_with_all = ["level", "out", "deploy", "yes", "lock", "unlock", "passphrase"])]
        upgrade: bool,
        /// Protect your key file with a passphrase.
        #[arg(long, conflicts_with_all = ["level", "deploy", "yes", "upgrade", "unlock", "passphrase"])]
        lock: bool,
        /// Remove the passphrase from your key file.
        #[arg(long, conflicts_with_all = ["level", "deploy", "yes", "upgrade", "lock", "passphrase"])]
        unlock: bool,
        /// Protect the new key with a passphrase.
        #[arg(long, conflicts_with_all = ["level", "deploy", "yes", "upgrade", "lock", "unlock"])]
        passphrase: bool,
    },
    /// Experimental key server: replace a level's key (docs/key-server.md).
    #[command(hide = true)]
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
    /// Show who you are and your levels.
    Whoami,
    /// Show what keyko sees on this machine and how to fix each problem.
    ///
    /// It changes nothing, works offline, and never unlocks or decrypts anything.
    Doctor,
    /// Let coding agents use keyko and ask you for permission (MCP server).
    ///
    /// Your agent starts it. Add it once, for example: claude mcp add keyko -- keyko mcp
    Mcp,
    /// Run `keyko check` before each commit that changes secrets/.
    InstallHook {
        /// Replace a pre-commit hook that keyko did not create.
        #[arg(long)]
        force: bool,
    },
    /// Look for known vulnerabilities, new versions and weak settings.
    Audit {
        /// Check only this machine and project, without the network.
        #[arg(long)]
        offline: bool,
        /// Fail on warnings too.
        #[arg(long)]
        strict: bool,
        /// Ask again instead of using answers from the last hour.
        #[arg(long)]
        no_cache: bool,
    },
}

#[derive(Subcommand)]
enum PeopleCmd {
    /// List people, their levels and keys (the default).
    List {
        /// Print whole public keys.
        #[arg(long)]
        full: bool,
    },
    /// Add someone by public key, give them more levels, or replace their key.
    Add {
        name: String,
        /// Their public key, from `keyko join`. Not needed to give more levels.
        key: Option<String>,
        /// Levels to give, separated by commas (default for someone new: dev).
        #[arg(long, alias = "level", value_delimiter = ',')]
        levels: Vec<String>,
    },
    /// Add someone with a one-time code, which they give to `keyko join`. Commits and pushes
    /// secrets/.
    Invite {
        name: String,
        /// Levels to give, separated by commas (default: dev).
        #[arg(long, alias = "level", value_delimiter = ',')]
        levels: Vec<String>,
        /// Allow levels other than dev. Until it is used, the code opens them.
        #[arg(long)]
        any_level: bool,
        /// Commit secrets/ but do not push.
        #[arg(long)]
        no_push: bool,
    },
    /// Remove someone, or only some of their levels, and list the values to rotate.
    Remove {
        name: String,
        /// Remove only these levels, separated by commas.
        #[arg(long, alias = "level", value_delimiter = ',')]
        levels: Vec<String>,
    },
}

#[derive(Subcommand)]
enum RecoveryCmd {
    /// Create a recovery code, or reuse one from another project. Commits and pushes secrets/.
    Setup {
        /// Commit secrets/ but do not push.
        #[arg(long)]
        no_push: bool,
    },
    /// Check that a recovery code works. Changes nothing.
    Verify {
        /// Whose recovery file (default: yours).
        name: Option<String>,
    },
    /// Replace your recovery code. Commits and pushes secrets/.
    Rotate {
        /// Commit secrets/ but do not push.
        #[arg(long)]
        no_push: bool,
    },
    /// Delete a recovery file (default: yours). Commits and pushes secrets/.
    Remove {
        name: Option<String>,
        /// Commit secrets/ but do not push.
        #[arg(long)]
        no_push: bool,
    },
}

#[derive(Subcommand)]
enum PairCmd {
    /// Show the names in the list.
    List { target: String, list: String },
    /// Add a pair with a random key, and save that key in each TARGET:VAR too.
    Add {
        target: String,
        list: String,
        name: String,
        #[arg(value_name = "TARGET:VAR")]
        also: Vec<String>,
    },
    /// Remove a pair. The last one cannot be removed.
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
