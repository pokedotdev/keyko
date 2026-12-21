//! `keyko join` with a command that prints your key: a password manager, an OS keychain or
//! anything else. Vendors appear only as presets that fill in an editable command; keyko runs
//! it once, checks the key is in [people], and saves it as `key_cmd` in the user config.

use std::io::BufRead;

use super::*;
use crate::keys::{KeyCmd, save_key_cmd};

/// How `keyko join` gets your key on a new machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Source {
    /// A recovery or invite code.
    Code,
    /// A command that prints the key.
    Command,
    /// A new key that a maintainer adds.
    NewKey,
}

/// Presets for the command source: (label, program it needs, command).
const PRESETS: &[(&str, &str, &str)] = &[
    ("1Password", "op", "op read op://Private/keyko/private-key"),
    ("Bitwarden", "bw", "bw get notes keyko-private-key"),
    ("pass", "pass", "pass show keyko/private-key"),
    (
        "macOS Keychain",
        "security",
        "security find-generic-password -s keyko -w",
    ),
    (
        "Secret Service",
        "secret-tool",
        "secret-tool lookup service keyko",
    ),
];

/// Whether `program` is an executable on PATH.
fn on_path(program: &str) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::env::var_os("PATH").is_some_and(|paths| {
        std::env::split_paths(&paths).any(|dir| {
            std::fs::metadata(dir.join(program))
                .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        })
    })
}

/// A line typed on the terminal, trimmed.
fn ask_line(prompt: &str) -> Result<String> {
    eprint!("{prompt}");
    std::io::stderr().flush().ok();
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| format!("cannot read the answer: {e}"))?;
    Ok(line.trim().to_string())
}

/// A numbered choice among `options`, `default` (0-based) on Enter.
fn ask_choice(title: &str, options: &[String], default: usize) -> Result<usize> {
    eprintln!("{title}");
    for (i, option) in options.iter().enumerate() {
        eprintln!("  {}) {option}", i + 1);
    }
    loop {
        let answer = ask_line(&format!("Choice [{}]: ", default + 1))?;
        if answer.is_empty() {
            return Ok(default);
        }
        match answer.parse::<usize>() {
            Ok(n) if (1..=options.len()).contains(&n) => return Ok(n - 1),
            _ => eprintln!("Type a number from 1 to {}.", options.len()),
        }
    }
}

/// Asks how to get your key, starting on the best option this project offers.
pub(super) fn ask_source(project: &Project, has_recovery: bool) -> Result<Source> {
    let invited = project.config.people.values().any(|p| p.invited.is_some());
    let code = match (has_recovery, invited) {
        (true, true) => "Recovery or invite code",
        (true, false) => "Recovery code (set up this machine with your code)",
        _ => "Invite code",
    };
    let options = [
        code.to_string(),
        "Password manager or other command that prints your key".to_string(),
        "New key (a maintainer adds it)".to_string(),
    ];
    let default = if has_recovery || invited { 0 } else { 2 };
    Ok(
        match ask_choice("How do you want to get your key?", &options, default)? {
            0 => Source::Code,
            1 => Source::Command,
            _ => Source::NewKey,
        },
    )
}

/// Agents never choose where your key comes from.
fn refuse_agent() -> Result<()> {
    if crate::keys::is_agent() {
        return Err(Error::new(
            "AGENT_REFUSED",
            format!(
                "agents cannot choose where your key comes from; ask the user to run it: {}",
                this_command()
            ),
        )
        .with_action(this_command()));
    }
    Ok(())
}

/// Asks for the command (a preset pre-fills it), then adopts it.
pub(super) fn ask_and_adopt(project: &Project, name: Option<&str>) -> Result<()> {
    refuse_agent()?;
    let mut options: Vec<String> = PRESETS
        .iter()
        .map(|(label, program, cmd)| {
            let missing = if on_path(program) {
                ""
            } else {
                "  (not found)"
            };
            format!("{label:<15} {cmd}{missing}")
        })
        .collect();
    options.push("Custom command".to_string());
    let default = PRESETS
        .iter()
        .position(|(_, program, _)| on_path(program))
        .unwrap_or(PRESETS.len());
    let choice = ask_choice("Command that prints your key:", &options, default)?;
    let cmd = match PRESETS.get(choice) {
        Some((_, _, preset)) => {
            let typed = ask_line(&format!("Command [{preset}]: "))?;
            if typed.is_empty() {
                preset.to_string()
            } else {
                typed
            }
        }
        None => ask_line("Command: ")?,
    };
    adopt(project, &cmd, name)
}

/// Runs `cmd` once, checks it prints the key of someone in [people] (`name`, when given), and
/// saves it as `key_cmd` in the user config. Nothing in the repository changes.
pub(super) fn adopt(project: &Project, cmd: &str, name: Option<&str>) -> Result<()> {
    refuse_agent()?;
    for var in ["KEYKO_KEY_FILE", "KEYKO_KEY_CMD"] {
        if std::env::var_os(var).is_some_and(|v| !v.is_empty()) {
            return fail(format!(
                "{var} is set, and it would take precedence over key_cmd; unset it first"
            ));
        }
    }
    let key_cmd = KeyCmd::Shell(cmd.trim().to_string());
    key_cmd.validate()?;
    let file = KeyFile::try_read_command(&key_cmd, false)?;
    let found = file
        .public
        .iter()
        .find_map(|k| project.config.person_of(k).map(|(n, p)| (n.to_string(), p)));
    let Some((person, entry)) = found else {
        return fail(format!(
            "the key that command prints ({}) is not in [people] of {}; check the command, or run \
             keyko join without it to be added",
            file.preferred_public().unwrap_or("none"),
            project.config.project
        ));
    };
    if let Some(name) = name
        && name != person
    {
        return fail(format!(
            "the key that command prints is {person}'s in [people], not {name}'s"
        ));
    }
    let path = save_key_cmd(cmd.trim())?;
    info(&format!("saved key_cmd to {}", path.display()));
    println!(
        "You are {person} in {}, with levels {}. Check with: keyko whoami",
        project.config.project,
        entry.levels.join(", ")
    );
    Ok(())
}
