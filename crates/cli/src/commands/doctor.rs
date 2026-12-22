//! `keyko doctor`: what keyko sees here (tools, project, your key, access per level, agent mode,
//! recovery, `check`) and what to do about each problem. Read-only and offline: it never
//! contacts the key server, unlocks a key file, or runs `key_cmd`.

use serde_json::{Value, json};

use super::*;
use crate::keys::{AGENT_ENV_VARS, UserConfig, is_agent, read_key_cmd_pub_cache};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Status {
    Ok,
    Info,
    Warning,
    Error,
}

impl Status {
    fn token(self) -> &'static str {
        match self {
            Status::Ok => "ok",
            Status::Info => "info",
            Status::Warning => "warning",
            Status::Error => "error",
        }
    }

    fn mark(self) -> &'static str {
        match self {
            Status::Ok => "✓",
            Status::Info => "·",
            Status::Warning => "!",
            Status::Error => "✗",
        }
    }
}

struct Item {
    status: Status,
    message: String,
    action: Option<String>,
}

struct Section {
    name: String,
    items: Vec<Item>,
}

impl Section {
    fn new(name: impl Into<String>) -> Section {
        Section {
            name: name.into(),
            items: Vec::new(),
        }
    }

    fn add(&mut self, status: Status, message: impl Into<String>) -> &mut Section {
        self.items.push(Item {
            status,
            message: message.into(),
            action: None,
        });
        self
    }

    fn fix(&mut self, status: Status, message: impl Into<String>, action: impl Into<String>) {
        self.items.push(Item {
            status,
            message: message.into(),
            action: Some(action.into()),
        });
    }
}

/// Your personal key as seen without unlocking it or running anything.
enum Peek {
    Missing,
    /// Public keys, and whether the file is passphrase-locked.
    File {
        public: Vec<String>,
        locked: bool,
    },
    /// Locked, and no `.pub` sidecar says which key it holds.
    LockedUnknown,
    /// The file is there but has no age key in it.
    Empty,
    /// `key_cmd`, with the public keys cached from its last run, if any.
    Command(Option<Vec<String>>),
    Unreadable(String),
}

fn peek_file(path: &Path) -> Peek {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => zeroize::Zeroizing::new(text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Peek::Missing,
        Err(e) => return Peek::Unreadable(e.to_string()),
    };
    if is_encrypted_key_file(&text) {
        let public: Vec<String> = std::fs::read_to_string(pub_sidecar(path))
            .unwrap_or_default()
            .lines()
            .map(str::trim)
            .filter(|l| is_public_key(l))
            .map(str::to_string)
            .collect();
        return if public.is_empty() {
            Peek::LockedUnknown
        } else {
            Peek::File {
                public,
                locked: true,
            }
        };
    }
    let (_, public) = parse_key_pairs(&text);
    if public.is_empty() {
        return Peek::Empty;
    }
    Peek::File {
        public,
        locked: false,
    }
}

/// Group or world permission bits on a private key file.
fn loose_mode(path: &Path) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(path).ok()?.permissions().mode() & 0o777;
    (mode & 0o077 != 0).then_some(mode)
}

/// Warns when others can read a private key file.
fn warn_loose_mode(key: &mut Section, path: &Path) {
    if let Some(mode) = loose_mode(path) {
        key.fix(
            Status::Warning,
            format!(
                "{} has permissions {mode:04o}; private keys should be 0600",
                path.display()
            ),
            format!("chmod 600 {}", shell_quote(&path.display().to_string())),
        );
    }
}

/// What `.age/key.txt` says about who you are, when your personal key does not.
enum Fallback {
    /// Not looked at, or nobody's key.
    Nobody,
    /// The person in `[people]` it belongs to, and their registered key.
    Person(String, String),
    LockedUnknown,
    Unreadable(String),
}

/// The second place `Keys::try_mine` looks for a person, read without unlocking anything.
fn peek_fallback(config: &Config, path: &Path) -> Fallback {
    match peek_file(path) {
        Peek::File { public, .. } if !public.iter().any(|k| config.break_glass.contains(k)) => {
            public
                .iter()
                .find_map(|k| config.person_of(k).map(|(n, _)| (n.to_string(), k.clone())))
                .map_or(Fallback::Nobody, |(name, k)| Fallback::Person(name, k))
        }
        Peek::LockedUnknown => Fallback::LockedUnknown,
        Peek::Unreadable(why) => Fallback::Unreadable(why),
        _ => Fallback::Nobody,
    }
}

pub(super) fn doctor(cwd: &Path) -> Result<()> {
    report(inspect(cwd, false))
}

/// What `doctor --json` gives, for an agent on MCP; `asks` when keyko can ask the user through it.
pub(super) fn data(cwd: &Path, asks: bool) -> Value {
    to_json(&inspect(cwd, asks))
}

fn inspect(cwd: &Path, asks: bool) -> Vec<Section> {
    let agent = is_agent();
    let mut sections = Vec::new();
    let found = Project::try_find(cwd);
    let project = found.as_ref().ok().and_then(|p| p.as_ref());

    // Tools.
    let mut tools = Section::new("Tools");
    tools.add(Status::Info, format!("keyko {}", env!("CARGO_PKG_VERSION")));
    let root = project
        .map(|p| p.root.clone())
        .unwrap_or_else(|| cwd.to_path_buf());
    match crate::sops::Sops::probe(&root) {
        Ok((bin, what)) => tools.add(Status::Ok, format!("{what} ({})", bin.display())),
        Err(why) => tools.add(Status::Info, why),
    };
    sections.push(tools);

    // Project.
    let mut proj = Section::new("Project");
    match &found {
        Ok(Some(p)) => {
            proj.add(
                Status::Ok,
                format!("{} ({})", p.config.project, p.show(&p.config_path())),
            );
            match Git::of(p) {
                Some(_) => proj.add(Status::Ok, "in a git repository"),
                None => proj.add(
                    Status::Warning,
                    "not in a git repository; share secrets/ some other way",
                ),
            };
            let plain = super::import::plain_env_files(&p.root);
            if !plain.is_empty() {
                proj.fix(
                    Status::Info,
                    format!(
                        ".env files in plain text: {}; keyko import can move them to secrets/",
                        plain.join(", ")
                    ),
                    "keyko import --scan",
                );
            }
        }
        Ok(None) => proj.fix(
            Status::Warning,
            "no secrets/config.toml here or above it",
            "keyko init",
        ),
        Err(e) => {
            proj.add(Status::Error, e.message.clone());
        }
    }
    sections.push(proj);

    // Your key.
    let mut key = Section::new("Your key");
    for var in ["SOPS_AGE_KEY", "SOPS_AGE_KEY_FILE"] {
        if std::env::var_os(var).is_some_and(|v| !v.is_empty()) {
            key.add(
                Status::Info,
                format!("{var} is set: keyko opens files with it, as in CI, and not with your key"),
            );
        }
    }
    // Whether `Keys::try_mine` gets past an unknown personal key: a user can unlock it or run
    // key_cmd, an agent may not.
    let mut can_ask = !agent;
    let (peek, label) = match resolve_personal_key_source(agent) {
        Ok(PersonalKeySource::Command { cmd, allow_agent }) => {
            can_ask |= allow_agent;
            (
                Peek::Command(read_key_cmd_pub_cache(&cmd)),
                "key_cmd".to_string(),
            )
        }
        Ok(PersonalKeySource::File(path) | PersonalKeySource::AgentFile(path)) => {
            warn_loose_mode(&mut key, &path);
            (peek_file(&path), path.display().to_string())
        }
        Err(e) => (Peek::Unreadable(e.message), personal_key_label(agent)),
    };
    // Who you are, found in the same order as `Keys::try_mine`: your personal key, then
    // `.age/key.txt` when it holds the key of someone in [people].
    let break_glass = project.map(|p| Keys::new(p).break_glass_file());
    let mut person = project.and_then(|p| match &peek {
        Peek::File { public, .. } | Peek::Command(Some(public)) => public
            .iter()
            .find_map(|k| p.config.person_of(k).map(|(n, _)| n.to_string())),
        _ => None,
    });
    let look_further = match &peek {
        Peek::Unreadable(_) => false,
        Peek::LockedUnknown | Peek::Command(None) => can_ask,
        _ => person.is_none(),
    };
    let fallback = match (project, &break_glass) {
        (Some(p), Some(path)) if look_further => peek_fallback(&p.config, path),
        _ => Fallback::Nobody,
    };
    let mut fallback_key = None;
    if let Fallback::Person(name, k) = &fallback {
        person = Some(name.clone());
        fallback_key = Some(k);
    }
    let public: Option<Vec<String>> = match peek {
        Peek::Missing if fallback_key.is_some() => {
            key.add(Status::Info, format!("no personal key at {label}"));
            None
        }
        Peek::Missing => {
            key.fix(
                Status::Warning,
                format!("no personal key at {label}"),
                "keyko join",
            );
            None
        }
        Peek::Unreadable(why) => {
            key.add(
                Status::Error,
                format!("cannot read your key at {label}: {why}"),
            );
            None
        }
        Peek::Empty => {
            key.add(
                Status::Error,
                format!("cannot read your key at {label}: it holds no age key"),
            );
            None
        }
        Peek::LockedUnknown => {
            key.fix(
                Status::Info,
                format!(
                    "{label} is passphrase-locked and has no .pub file saying which key it holds"
                ),
                "keyko whoami",
            );
            None
        }
        Peek::Command(None) => {
            key.fix(
                Status::Info,
                "key_cmd is set but has not run yet, so its public key is unknown",
                "keyko whoami",
            );
            None
        }
        Peek::Command(Some(public)) => {
            key.add(
                Status::Ok,
                "from key_cmd (public key cached from its last run)",
            );
            Some(public)
        }
        Peek::File { public, locked } => {
            key.add(
                Status::Ok,
                format!(
                    "{label}{}",
                    if locked { " (passphrase-locked)" } else { "" }
                ),
            );
            Some(public)
        }
    };
    if let Some(public) = &public {
        if !public.iter().any(|k| is_pq_public_key(k)) {
            key.fix(
                Status::Warning,
                "it is a legacy X25519 key, not post-quantum",
                "keyko keygen --upgrade",
            );
        } else {
            key.add(Status::Ok, "post-quantum (ML-KEM-768 + X25519)");
        }
    }
    if let Some(path) = &break_glass {
        match &fallback {
            Fallback::Nobody => {}
            Fallback::Person(_, k) => {
                warn_loose_mode(&mut key, path);
                key.add(
                    Status::Ok,
                    format!("{} holds your key for this project", path.display()),
                );
                if !is_pq_public_key(k) {
                    key.fix(
                        Status::Warning,
                        "your key for this project is a legacy X25519 key, not post-quantum",
                        "keyko keygen --upgrade",
                    );
                }
            }
            Fallback::LockedUnknown => key.fix(
                Status::Info,
                format!(
                    "{} is passphrase-locked and has no .pub file, so it may hold your key for this project",
                    path.display()
                ),
                "keyko whoami",
            ),
            Fallback::Unreadable(why) => {
                key.add(
                    Status::Error,
                    format!("cannot read {}: {why}", path.display()),
                );
            }
        }
    }
    if let Some(p) = project {
        match (&person, &public) {
            (Some(name), _) => {
                key.add(
                    Status::Ok,
                    format!(
                        "you are {name} in [people], with levels {}",
                        p.config.people[name].levels.join(", ")
                    ),
                );
            }
            // Only when the other key file cannot be yours: adding a key can replace the current one.
            (None, Some(public))
                if !p.config.people.is_empty() && matches!(fallback, Fallback::Nobody) =>
            {
                let preferred = public
                    .iter()
                    .find(|k| is_pq_public_key(k))
                    .or(public.first())
                    .cloned()
                    .unwrap_or_default();
                key.fix(
                    Status::Warning,
                    "your key is not in [people]; a maintainer adds it",
                    format!(
                        "keyko people add {} {preferred} --levels {}",
                        suggested_name(),
                        default_level(&p.config)
                    ),
                );
            }
            _ => {}
        }
    }
    if agent && let Some(path) = UserConfig::load().ok().and_then(|c| c.agent_key_path()) {
        key.add(
            Status::Info,
            format!("agent mode uses agent_key_file {}", path.display()),
        );
    }
    sections.push(key);

    let Some(p) = project else {
        return sections;
    };
    let config = &p.config;
    let keys = Keys::new(p);
    let server = keys.server();
    let break_glass = keys.break_glass_file();
    let has_break_glass = fallback_key.is_none()
        && break_glass.is_file()
        && (!agent || config.agents.allow_break_glass);

    // Access per level.
    let mut access = Section::new("Access");
    let mine: Vec<String> = person
        .as_ref()
        .map(|n| config.people[n].levels.clone())
        .unwrap_or_default();
    for level in config.all_levels() {
        let how = if mine.contains(&level) {
            Some((Status::Ok, "your key", None))
        } else if config.is_shared(&level) && server.is_some() {
            Some((
                Status::Info,
                "through the key server, if it grants it (not contacted)",
                Some("keyko whoami".to_string()),
            ))
        } else if has_break_glass {
            Some((Status::Ok, "the break-glass key", None))
        } else {
            None
        };
        match how {
            Some(_) if asks && !config.agents.allows_level(&level) => {
                access.add(Status::Info, format!("{level}: keyko asks the user first"));
            }
            Some(_) if agent && !config.agents.allows_level(&level) => {
                access.add(
                    Status::Info,
                    format!("{level}: not for agents ([agents].levels in secrets/config.toml)"),
                );
            }
            Some((status, what, None)) => {
                access.add(status, format!("{level}: {what}"));
            }
            Some((status, what, Some(fix))) => access.fix(status, format!("{level}: {what}"), fix),
            None => match &person {
                Some(name) => access.fix(
                    Status::Info,
                    format!("{level}: not given to {name}"),
                    format!("keyko people add {name} --levels {level}"),
                ),
                None => {
                    access.add(Status::Info, format!("{level}: no key here opens it"));
                }
            },
        }
    }
    sections.push(access);

    // Agent mode.
    let mut agents = Section::new("Agent mode");
    if agent {
        let vars: Vec<&str> = AGENT_ENV_VARS
            .iter()
            .copied()
            .filter(|v| std::env::var_os(v).is_some_and(|x| !x.is_empty()))
            .collect();
        let how = if vars.is_empty() {
            "keyko mcp".to_string()
        } else {
            vars.join(", ")
        };
        agents.add(Status::Info, format!("detected ({how})"));
        agents.add(
            Status::Info,
            format!("agents open {}", config.agents.levels_summary()),
        );
        if !config.agents.allow.is_empty() {
            let allowed: Vec<String> = config
                .agents
                .allow
                .iter()
                .map(|c| format!("{c:?}").to_lowercase())
                .collect();
            agents.add(
                Status::Info,
                format!("[agents].allow: {}", allowed.join(", ")),
            );
        }
    } else {
        agents.add(
            Status::Info,
            format!(
                "not detected; under a coding agent keyko opens {}",
                config.agents.levels_summary()
            ),
        );
    }
    if !asks {
        agents.add(
            Status::Info,
            "agents connected to `keyko mcp` can ask you for the rest (docs/agents.md)",
        );
    }
    sections.push(agents);

    // Recovery.
    if !config.people.is_empty() {
        let mut recovery = Section::new("Recovery");
        let names = p.recovery_names();
        match &person {
            Some(name) if names.contains(name) => {
                let state = Git::of(p).map(|g| g.pushed(&p.recovery_file(name)));
                match state {
                    Some((token, text)) if token != "pushed" => recovery.add(
                        Status::Warning,
                        format!("you have a recovery file, but it is {text}"),
                    ),
                    _ => recovery.add(Status::Ok, "you have a recovery file"),
                };
            }
            Some(_) => recovery.fix(
                Status::Info,
                "no recovery file: a new machine needs this one, a teammate, or your password manager",
                "keyko recovery setup",
            ),
            None => {}
        }
        for name in names.iter().filter(|n| !config.people.contains_key(*n)) {
            recovery.fix(
                Status::Warning,
                format!("secrets/recovery/{name}.age belongs to nobody in [people]"),
                format!("keyko recovery remove {name}"),
            );
        }
        if !recovery.items.is_empty() {
            sections.push(recovery);
        }
    }

    // keyko check.
    let mut check = Section::new("Check");
    match inspect_project(p, false) {
        Ok(findings) if findings.is_empty() => {
            check.add(Status::Ok, "keyko check finds no problems");
        }
        Ok(findings) => {
            for f in findings {
                let status = match f.severity {
                    CheckSeverity::Error => Status::Error,
                    CheckSeverity::Warning => Status::Warning,
                };
                match f.remediation {
                    Some(fix) => check.fix(status, f.message, fix),
                    None => {
                        check.add(status, f.message);
                    }
                }
            }
        }
        Err(e) => {
            check.add(Status::Error, e.message);
        }
    }
    sections.push(check);
    sections
}

fn count(sections: &[Section], status: Status) -> usize {
    sections
        .iter()
        .flat_map(|s| &s.items)
        .filter(|i| i.status == status)
        .count()
}

fn to_json(sections: &[Section]) -> Value {
    let data: Vec<Value> = sections
        .iter()
        .map(|s| {
            json!({
                "name": s.name,
                "items": s.items.iter().map(|i| json!({
                    "status": i.status.token(),
                    "message": i.message,
                    "action": i.action,
                })).collect::<Vec<_>>(),
            })
        })
        .collect();
    json!({
        "sections": data,
        "summary": {
            "errors": count(sections, Status::Error),
            "warnings": count(sections, Status::Warning),
        },
    })
}

fn report(sections: Vec<Section>) -> Result<()> {
    let (errors, warnings) = (
        count(&sections, Status::Error),
        count(&sections, Status::Warning),
    );
    if crate::output::json() {
        crate::output::print_data(to_json(&sections));
        return Ok(());
    }
    for (i, section) in sections.iter().enumerate() {
        if i > 0 {
            println!();
        }
        println!("{}", section.name);
        for item in &section.items {
            match item
                .action
                .as_ref()
                .filter(|a| !item.message.contains(a.as_str()))
            {
                Some(action) => println!("  {} {} — {action}", item.status.mark(), item.message),
                None => println!("  {} {}", item.status.mark(), item.message),
            }
        }
    }
    println!();
    println!(
        "{}",
        match (errors, warnings) {
            (0, 0) => "Nothing to fix.".to_string(),
            (e, w) => format!(
                "{e} error{}, {w} warning{}.",
                if e == 1 { "" } else { "s" },
                if w == 1 { "" } else { "s" }
            ),
        }
    );
    Ok(())
}
