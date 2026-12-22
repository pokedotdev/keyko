//! `keyko import`: moves the values of `.env` files into secrets/. Whoever plans it, often a coding
//! agent, works with names; the values go from the file to sops and are never shown. The plan
//! comes on stdin, so nothing has to write it to disk.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::*;
use crate::envfile::{self, Reading, Var};

/// Directories that hold no `.env` files of the project itself.
const SKIPPED_DIRS: &[&str] = &[
    ".git",
    ".cache",
    ".direnv",
    ".next",
    ".nuxt",
    ".venv",
    "__pycache__",
    "build",
    "dist",
    "node_modules",
    "secrets",
    "target",
    "vendor",
    "venv",
];

/// Larger files are not `.env` files.
const MAX_SIZE: u64 = 1024 * 1024;

pub struct Options {
    pub file: Option<String>,
    pub entry: Entry,
    pub plan: bool,
    pub scan: bool,
    pub dry_run: bool,
    pub yes: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    import: Vec<Entry>,
}

/// What to do with one file. Every list holds names as the file has them.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub from: String,
    pub to: String,
    /// Import only these.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub only: Vec<String>,
    /// Leave these out.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skip: Vec<String>,
    /// Keep these exactly as written.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub literal: Vec<String>,
    /// Resolve `$NAME` and backslash escapes in these.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub expand: Vec<String>,
    /// Replace these when secrets/ has another value.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub overwrite: Vec<String>,
    /// New names: `{ OLD = "NEW" }`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub rename: BTreeMap<String, String>,
}

/// A value on its way to a target.
struct Incoming {
    value: Zeroizing<String>,
    /// Its file and its name there.
    from: String,
    old_name: String,
    overwrite: bool,
}

/// What happens to a name in a target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Change {
    Added,
    Replaced,
    Same,
    Kept,
    /// The target has the name, and an agent may not open it to compare.
    Present,
}

struct Target {
    file: PathBuf,
    level: String,
    values: BTreeMap<String, Incoming>,
    changes: BTreeMap<String, Change>,
}

struct Source {
    /// As shown: from the project's root, or `-`.
    name: String,
    git: GitState,
    empty: Vec<String>,
    skipped: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GitState {
    /// In a commit, so its values stay in the history.
    Committed,
    Ignored,
    /// Not committed yet, and nothing stops it.
    Exposed,
    Unknown,
}

impl GitState {
    fn code(self) -> Option<&'static str> {
        match self {
            GitState::Committed => Some("committed"),
            GitState::Ignored => Some("ignored"),
            GitState::Exposed => Some("not_ignored"),
            GitState::Unknown => None,
        }
    }
}

struct Prepared {
    targets: Vec<Target>,
    sources: Vec<Source>,
    /// Stored names whose line breaks become `\n`.
    line_breaks: Vec<String>,
    /// `.env` files the plan does not mention.
    left: Vec<String>,
}

pub(super) fn import(cwd: &Path, options: Options) -> Result<()> {
    if options.scan {
        return scan(cwd);
    }
    let project = Project::find(cwd)?;
    let mut piped = None;
    let plan = if options.plan {
        read_plan()?
    } else {
        let Some(file) = &options.file else {
            return Err(Error::new(
                "USAGE",
                "say what to import, such as: keyko import .env --to dev; to see the .env files of the project, run: keyko import --scan",
            )
            .with_action("keyko import --scan"));
        };
        let from = if file == "-" {
            piped = Some(read_stdin()?);
            file.clone()
        } else {
            let path = inside(&project.root, &cwd.join(file), file)?;
            shown(&project.root, &path)
        };
        Plan {
            import: vec![Entry {
                from,
                ..options.entry.clone()
            }],
        }
    };
    let ctx = Ctx::new(project);
    let prepared = ctx.prepare_import(&plan, piped.as_ref())?;
    let json = crate::output::json();
    let writes = prepared.writes();
    let asks = !options.yes && !options.dry_run && !crate::keys::is_agent();
    if !json || asks {
        eprint!("{}", prepared.describe(&ctx.project));
    }
    if options.dry_run || writes == 0 {
        if json {
            crate::output::print_data(prepared.to_json(&ctx.project, false, None));
        } else if options.dry_run {
            info("this was a dry run; nothing changed");
        } else {
            info("nothing to import: secrets/ already has these names");
            prepared.advise(cwd, &ctx.project.root);
        }
        return Ok(());
    }
    if crate::keys::is_agent() {
        // Whoever approves decides which level each file goes to, so an agent never does it alone.
        let command = if options.plan {
            plan.command()
        } else {
            this_command()
        };
        return Err(Error::new(
            "AGENT_REFUSED",
            format!(
                "agents cannot import secrets on their own; ask the user to run it:\n{command}"
            ),
        )
        .with_action(command));
    }
    if !options.yes && !confirm(&format!("Import {}?", count(writes, "value")))? {
        return fail("nothing imported");
    }
    let verified = ctx.apply_import(&prepared)?;
    if json {
        crate::output::print_data(prepared.to_json(&ctx.project, true, Some(verified)));
        return Ok(());
    }
    info(&format!(
        "imported {}{}",
        count(writes, "value"),
        if verified {
            ", and checked that they open"
        } else {
            "; you cannot open every level, so ask someone who can to check them"
        }
    ));
    prepared.advise(cwd, &ctx.project.root);
    info("then run keyko check, and commit secrets/");
    Ok(())
}

fn count(n: usize, what: &str) -> String {
    format!("{n} {what}{}", if n == 1 { "" } else { "s" })
}

fn read_stdin() -> Result<Zeroizing<String>> {
    if std::io::stdin().is_terminal() {
        return fail("this reads from stdin; pipe it in");
    }
    let mut text = Zeroizing::new(String::new());
    std::io::stdin()
        .take(MAX_SIZE + 1)
        .read_to_string(&mut text)
        .map_err(|e| format!("cannot read stdin: {e}"))?;
    if text.len() as u64 > MAX_SIZE {
        return fail("stdin is too large to be a .env file or a plan");
    }
    Ok(text)
}

fn read_plan() -> Result<Plan> {
    let text = read_stdin()?;
    let plan: Plan = toml::from_str(&text).map_err(|e| {
        // Only the message: the line it would quote may be a value, if this is not a plan.
        let line = e.span().map(|s| text[..s.start].matches('\n').count() + 1);
        Error::new(
            "PLAN_INVALID",
            format!(
                "the plan is not valid{}: expected TOML with [[import]] tables that have from and to, and optionally only, skip, rename, literal, expand and overwrite",
                line.map(|l| format!(" at line {l}")).unwrap_or_default()
            ),
        )
    })?;
    if plan.import.is_empty() {
        return fail_code("PLAN_INVALID", "the plan imports nothing");
    }
    Ok(plan)
}

impl Plan {
    /// The command that runs this plan, to hand to the user.
    fn command(&self) -> String {
        let text = toml::to_string(self).expect("a plan encodes");
        let mut end = "PLAN".to_string();
        while text.lines().any(|l| l == end) {
            end.push('_');
        }
        format!("keyko import --plan <<'{end}'\n{}\n{end}", text.trim_end())
    }
}

/// The real path of a file, which must be in the project: keyko may run outside an agent's sandbox.
fn inside(root: &Path, path: &Path, shown: &str) -> Result<PathBuf> {
    let real = path
        .canonicalize()
        .map_err(|e| Error::new("SOURCE_INVALID", format!("cannot read {shown}: {e}")))?;
    if !real.starts_with(root) || !real.is_file() {
        return fail_code(
            "SOURCE_INVALID",
            format!(
                "{shown} is not a file of this project; to import from elsewhere, pipe it to: keyko import - --to TARGET"
            ),
        );
    }
    Ok(real)
}

/// A path as people see it, from the project's root.
fn shown(root: &Path, file: &Path) -> String {
    file.strip_prefix(root)
        .unwrap_or(file)
        .display()
        .to_string()
}

fn load(path: &Path, shown: &str) -> Result<Vec<Var>> {
    let invalid = |why: String| Error::new("SOURCE_INVALID", why);
    let size = std::fs::metadata(path)
        .map_err(|e| invalid(format!("cannot read {shown}: {e}")))?
        .len();
    if size > MAX_SIZE {
        return Err(invalid(format!("{shown} is too large to be a .env file")));
    }
    let text = Zeroizing::new(
        std::fs::read_to_string(path).map_err(|e| invalid(format!("cannot read {shown}: {e}")))?,
    );
    parse(&text, shown)
}

fn parse(text: &str, shown: &str) -> Result<Vec<Var>> {
    envfile::parse(text)
        .map_err(|e| Error::new("SOURCE_INVALID", format!("{shown}:{} {}", e.line, e.why)))
}

fn git_in(root: &Path, args: &[&str]) -> Option<String> {
    Git {
        root: root.to_path_buf(),
        dir: root.to_path_buf(),
    }
    .run(args)
    .ok()
}

fn git_state(root: &Path, file: &str) -> GitState {
    if git_in(root, &["rev-parse", "--is-inside-work-tree"]).is_none() {
        return GitState::Unknown;
    }
    let committed = git_in(root, &["ls-files", "--error-unmatch", "--", file]).is_some()
        || git_in(root, &["log", "--all", "-1", "--format=%h", "--", file])
            .is_some_and(|out| !out.trim().is_empty());
    if committed {
        GitState::Committed
    } else if git_in(root, &["check-ignore", "-q", "--", file]).is_some() {
        GitState::Ignored
    } else {
        GitState::Exposed
    }
}

/// Whether a file is a template for others to copy, with no real values.
fn is_example(name: &str) -> bool {
    ["example", "sample", "template", "dist"]
        .iter()
        .any(|w| name.split(['.', '-', '_']).any(|part| part == *w))
}

fn is_env_file(name: &str) -> bool {
    name == ".env"
        || name.starts_with(".env.")
        || (name.ends_with(".env") && name.len() > 4)
        || name == ".dev.vars"
        || name.starts_with(".dev.vars.")
}

/// The `.env` files under a directory, sorted. Skips other checkouts and `secrets/`.
pub(super) fn env_files(root: &Path) -> Vec<PathBuf> {
    fn walk(dir: &Path, root: &Path, out: &mut Vec<PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let (path, name) = (entry.path(), entry.file_name());
            let name = name.to_string_lossy();
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if kind.is_dir() {
                if !SKIPPED_DIRS.contains(&name.as_ref()) && !path.join(".git").exists() {
                    walk(&path, root, out);
                }
            } else if is_env_file(&name)
                && path
                    .canonicalize()
                    .is_ok_and(|real| real.is_file() && real.starts_with(root))
            {
                out.push(path);
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out.sort();
    out
}

/// The `.env` files that seem to hold real values, as shown to people.
pub(super) fn plain_env_files(root: &Path) -> Vec<String> {
    env_files(root)
        .iter()
        .filter(|f| {
            !f.file_name()
                .is_some_and(|n| is_example(&n.to_string_lossy()))
        })
        .map(|f| shown(root, f))
        .collect()
}

/// `--scan`: what the project's `.env` files hold, without values. Works before `keyko init`.
fn scan(cwd: &Path) -> Result<()> {
    let root = match Project::try_find(cwd) {
        Ok(Some(p)) => p.root,
        _ => git_in(cwd, &["rev-parse", "--show-toplevel"])
            .map(|out| PathBuf::from(out.trim()))
            .unwrap_or_else(|| cwd.to_path_buf()),
    };
    let mut files = Vec::new();
    for path in env_files(&root) {
        let name = shown(&root, &path);
        let example = path
            .file_name()
            .is_some_and(|n| is_example(&n.to_string_lossy()));
        let vars = load(&path, &name);
        files.push((git_state(&root, &name), name, example, vars));
    }

    // Names that share a value, so whoever plans sees what is reused.
    let mut same: Vec<Vec<(&str, &Var)>> = Vec::new();
    for (_, file, example, vars) in &files {
        for var in vars.iter().flatten().filter(|_| !example) {
            match same.iter_mut().find(|g| g[0].1.same_secret(var)) {
                Some(group) => group.push((file, var)),
                None => same.push(vec![(file, var)]),
            }
        }
    }
    same.retain(|g| g.len() > 1);

    if crate::output::json() {
        crate::output::print_data(json!({
            "files": files.iter().map(|(git, file, example, vars)| json!({
                "path": file,
                "example": example,
                "git": git.code(),
                "error": vars.as_ref().err().map(|e| &e.message),
                "variables": vars.iter().flatten().map(|v| json!({
                    "name": v.name,
                    "line": v.line,
                    "empty": v.is_empty(),
                    "unclear": v.unclear(),
                    "looks_live": v.looks_live(),
                })).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
            "same_value": same.iter().map(|g| g.iter().map(|(file, v)| json!({
                "file": file, "name": v.name,
            })).collect::<Vec<_>>()).collect::<Vec<_>>(),
        }));
        return Ok(());
    }
    if files.is_empty() {
        println!("No .env files in {}.", root.display());
        return Ok(());
    }
    for (git, file, example, vars) in &files {
        let mut notes = Vec::new();
        if *example {
            notes.push("example");
        }
        match git {
            GitState::Committed if !example => notes.push("committed to git"),
            GitState::Exposed if !example => notes.push("not in .gitignore"),
            _ => {}
        }
        println!(
            "{file}{}",
            if notes.is_empty() {
                String::new()
            } else {
                format!("  ({})", notes.join(", "))
            }
        );
        let vars = match vars {
            Ok(vars) => vars,
            Err(e) => {
                println!("  cannot read it: {}", e.message);
                continue;
            }
        };
        let names = |f: &dyn Fn(&&Var) -> bool| -> Vec<String> {
            vars.iter().filter(f).map(|v| v.name.clone()).collect()
        };
        row("names", &names(&|v| !v.is_empty()));
        row("empty", &names(&|v| v.is_empty()));
        if *example {
            continue;
        }
        row("looks live", &names(&|v| v.looks_live()));
        for v in vars {
            if let Some(why) = v.unclear() {
                println!("  {:<11} {} {why}", "unclear", v.name);
            }
        }
    }
    for group in &same {
        println!(
            "same value: {}",
            group
                .iter()
                .map(|(file, v)| format!("{} in {file}", v.name))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    Ok(())
}

fn row(label: &str, names: &[String]) {
    if !names.is_empty() {
        println!("  {label:<11} {}", names.join(", "));
    }
}

impl Ctx {
    /// Reads the files and works out every change, without writing. Reports every problem of the
    /// plan at once.
    fn prepare_import(&self, plan: &Plan, piped: Option<&Zeroizing<String>>) -> Result<Prepared> {
        let root = &self.project.root;
        let mut files: BTreeMap<String, Vec<Var>> = BTreeMap::new();
        for entry in &plan.import {
            if files.contains_key(&entry.from) {
                continue;
            }
            let vars = match piped {
                Some(text) => parse(text, "stdin")?,
                None => load(
                    &inside(root, &root.join(&entry.from), &entry.from)?,
                    &entry.from,
                )?,
            };
            files.insert(entry.from.clone(), vars);
        }

        let mut wrong: Vec<String> = Vec::new();
        let mut unclear: Vec<String> = Vec::new();
        let mut targets: BTreeMap<PathBuf, Target> = BTreeMap::new();
        let mut used: BTreeSet<(String, String)> = BTreeSet::new();
        let mut skipped: BTreeSet<(String, String)> = BTreeSet::new();
        let mut line_breaks = Vec::new();
        for entry in &plan.import {
            let from = &entry.from;
            let vars = &files[from];
            let listed = [
                ("only", &entry.only),
                ("skip", &entry.skip),
                ("literal", &entry.literal),
                ("expand", &entry.expand),
                ("overwrite", &entry.overwrite),
            ];
            let renamed: Vec<String> = entry.rename.keys().cloned().collect();
            for (list, names) in listed.into_iter().chain([("rename", &renamed)]) {
                for name in names {
                    if !vars.iter().any(|v| v.name == *name) {
                        wrong.push(format!("{list} names {name}, which is not in {from}"));
                    }
                }
            }
            skipped.extend(entry.skip.iter().map(|n| (from.clone(), n.clone())));

            let file = self.resolve(&entry.to)?;
            let level = self
                .config()
                .level_of(&self.project.rel(&file))?
                .to_string();
            let target = targets.entry(file.clone()).or_insert_with(|| Target {
                file,
                level,
                values: BTreeMap::new(),
                changes: BTreeMap::new(),
            });
            for var in vars {
                let wanted = entry.only.is_empty() || entry.only.contains(&var.name);
                if var.is_empty() || !wanted || entry.skip.contains(&var.name) {
                    continue;
                }
                used.insert((from.clone(), var.name.clone()));
                let name = entry.rename.get(&var.name).unwrap_or(&var.name);
                if require_variable(name).is_err() {
                    wrong.push(format!(
                        "{name} in {from} is not a valid name; rename it, or add it to skip"
                    ));
                    continue;
                }
                let how = match (
                    entry.literal.contains(&var.name),
                    entry.expand.contains(&var.name),
                ) {
                    (true, true) => {
                        wrong.push(format!("{} is in both literal and expand", var.name));
                        continue;
                    }
                    (true, false) => Reading::Literal,
                    (false, true) => Reading::Expand,
                    (false, false) => Reading::Plain,
                };
                let value = match var.value(how, vars) {
                    Ok(value) => value,
                    Err(why) => {
                        unclear.push(format!("{} ({from}:{}) {why}", var.name, var.line));
                        continue;
                    }
                };
                if var.breaks_lines(how) {
                    line_breaks.push(name.clone());
                }
                let incoming = Incoming {
                    value,
                    from: from.clone(),
                    old_name: var.name.clone(),
                    overwrite: entry.overwrite.contains(&var.name),
                };
                match target.values.get_mut(name) {
                    Some(have) if have.value != incoming.value => wrong.push(format!(
                        "{name} has different values in {} and {from}; skip it in one of them",
                        have.from
                    )),
                    Some(have) => have.overwrite |= incoming.overwrite,
                    None => {
                        target.values.insert(name.clone(), incoming);
                    }
                }
            }
        }
        for (from, vars) in &files {
            for var in vars.iter().filter(|v| !v.is_empty()) {
                let key = (from.clone(), var.name.clone());
                if !used.contains(&key) && !skipped.contains(&key) {
                    wrong.push(format!(
                        "{} in {from} is not imported anywhere; import it, or add it to skip",
                        var.name
                    ));
                }
            }
        }
        if !wrong.is_empty() {
            return fail_code("PLAN_INVALID", bullets("fix the plan", &wrong));
        }
        if !unclear.is_empty() {
            return fail_code(
                "VALUE_UNCLEAR",
                bullets(
                    "programs may read these values in different ways; add each one to literal (keep it as written, with line breaks as \\n), to expand (resolve $NAME and backslashes, as a shell does) or to skip",
                    &unclear,
                ),
            );
        }

        let mut targets: Vec<Target> = targets.into_values().collect();
        for target in &mut targets {
            self.compare(target)?;
        }
        let sources = files
            .iter()
            .map(|(from, vars)| Source {
                name: from.clone(),
                git: if piped.is_some() {
                    GitState::Unknown
                } else {
                    git_state(root, from)
                },
                empty: vars
                    .iter()
                    .filter(|v| v.is_empty())
                    .map(|v| v.name.clone())
                    .collect(),
                skipped: vars
                    .iter()
                    .filter(|v| !v.is_empty() && !used.contains(&(from.clone(), v.name.clone())))
                    .map(|v| v.name.clone())
                    .collect(),
            })
            .collect();
        let left = if piped.is_some() || plan.import.len() == 1 {
            Vec::new()
        } else {
            plain_env_files(root)
                .into_iter()
                .filter(|f| !files.contains_key(f))
                .collect()
        };
        line_breaks.sort();
        line_breaks.dedup();
        Ok(Prepared {
            targets,
            sources,
            line_breaks,
            left,
        })
    }

    /// Fills in what changes in a target, by comparing with what it has.
    fn compare(&self, target: &mut Target) -> Result<()> {
        self.ensure_file_pq(&target.file)?;
        let mut names = Vec::new();
        let mut have = None;
        if target.file.is_file() {
            names = dotenv::names(&read(&target.file)?);
            let closed = crate::keys::is_agent()
                && !crate::keys::key_in_environment()
                && !self.config().agents.allows_level(&target.level);
            if !closed && target.values.keys().any(|n| names.contains(n)) {
                have = Some(self.decrypt(&Keys::new(&self.project), &target.file)?);
            }
        }
        for (name, incoming) in &target.values {
            let change = if !names.contains(name) {
                Change::Added
            } else {
                match have.as_ref().and_then(|text| dotenv::get_var(text, name)) {
                    Some(value) if value == incoming.value.as_str() => Change::Same,
                    Some(_) if incoming.overwrite => Change::Replaced,
                    Some(_) => Change::Kept,
                    None => Change::Present,
                }
            };
            target.changes.insert(name.clone(), change);
        }
        Ok(())
    }

    /// Writes every target, or none. Each is encrypted and opened again before the first write.
    /// False when a level could not be opened to check it.
    fn apply_import(&self, prepared: &Prepared) -> Result<bool> {
        self.project.write_sops_yaml()?;
        let sops = self.sops()?;
        let staging =
            tempfile::tempdir().map_err(|e| format!("cannot create a temporary directory: {e}"))?;
        let keys = Keys::new(&self.project);
        let mut verified = true;
        let mut staged: Vec<(&Target, String, Option<String>)> = Vec::new();
        for (i, target) in prepared.targets.iter().enumerate() {
            let writes: Vec<(&String, &Incoming)> = target
                .values
                .iter()
                .filter(|(n, _)| matches!(target.changes[*n], Change::Added | Change::Replaced))
                .collect();
            if writes.is_empty() {
                continue;
            }
            // Only encrypted text goes there.
            let copy = staging.path().join(format!("{i}.env"));
            let before = if target.file.is_file() {
                let before = read(&target.file)?;
                write(&copy, &before)?;
                let key = self.key_for(&keys, &target.file)?;
                for (name, incoming) in &writes {
                    let value = Zeroizing::new(
                        serde_json::to_string(incoming.value.as_str()).expect("a string encodes"),
                    );
                    sops.output(
                        &key,
                        &[
                            "set",
                            "--value-stdin",
                            &path_str(&copy)?,
                            &format!("[\"{name}\"]"),
                        ],
                        Some(value.as_bytes()),
                    )?;
                }
                Some(before)
            } else {
                let mut plain = Zeroizing::new(String::new());
                for (name, incoming) in &writes {
                    plain.push_str(name);
                    plain.push('=');
                    plain.push_str(&incoming.value);
                    plain.push('\n');
                }
                // Encrypting needs only public keys.
                let key = keys.for_levels(&BTreeSet::new())?;
                let out = sops.encrypt(&key, &target.file, plain.as_bytes())?;
                write(&copy, &one_newline(&String::from_utf8_lossy(&out)))?;
                None
            };
            let show = self.project.show(&target.file);
            match self.key_for(&keys, &target.file) {
                Ok(key) => {
                    let text = sops.decrypt(&key, &copy)?;
                    let wrong = writes.iter().find(|(name, incoming)| {
                        dotenv::get_var(&text, name) != Some(incoming.value.as_str())
                    });
                    if let Some((name, _)) = wrong {
                        return fail(format!(
                            "{name} does not read back the same from {show}; nothing was imported"
                        ));
                    }
                }
                Err(_) if before.is_none() => verified = false,
                Err(e) => return Err(e),
            }
            staged.push((target, read(&copy)?, before));
        }
        for (done, (target, text, _)) in staged.iter().enumerate() {
            let written = target
                .file
                .parent()
                .map_or(Ok(()), std::fs::create_dir_all)
                .and_then(|_| std::fs::write(&target.file, text));
            if let Err(e) = written {
                for (target, _, before) in &staged[..=done] {
                    match before {
                        Some(before) => std::fs::write(&target.file, before).ok(),
                        None => std::fs::remove_file(&target.file).ok(),
                    };
                }
                return fail(format!(
                    "cannot write {}: {e}; nothing was imported",
                    self.project.show(&target.file)
                ));
            }
        }
        Ok(verified)
    }
}

fn bullets(title: &str, items: &[String]) -> String {
    format!("{title}:\n  - {}", items.join("\n  - "))
}

impl Target {
    /// `NAME`, or `NEW (from OLD)`, of the names with a change.
    fn names(&self, change: Change) -> Vec<String> {
        self.values
            .iter()
            .filter(|(n, _)| self.changes[*n] == change)
            .map(|(name, i)| {
                if *name == i.old_name {
                    name.clone()
                } else {
                    format!("{name} (from {})", i.old_name)
                }
            })
            .collect()
    }

    fn sources(&self) -> Vec<String> {
        let mut from: Vec<String> = self.values.values().map(|i| i.from.clone()).collect();
        from.sort();
        from.dedup();
        from
    }
}

impl Prepared {
    /// How many values would be written.
    fn writes(&self) -> usize {
        self.targets
            .iter()
            .flat_map(|t| t.changes.values())
            .filter(|c| matches!(c, Change::Added | Change::Replaced))
            .count()
    }

    fn describe(&self, project: &Project) -> String {
        fn add(out: &mut String, label: &str, names: &[String], note: &str) {
            if !names.is_empty() {
                out.push_str(&format!("  {label:<9} {}{note}\n", names.join(", ")));
            }
        }
        let mut out = String::new();
        for t in self.targets.iter().filter(|t| !t.values.is_empty()) {
            out.push_str(&format!(
                "{} -> {} (level {})\n",
                t.sources().join(", "),
                project.show(&t.file),
                t.level
            ));
            add(&mut out, "new", &t.names(Change::Added), "");
            add(&mut out, "replaced", &t.names(Change::Replaced), "");
            add(&mut out, "same", &t.names(Change::Same), "");
            let note = "  (secrets/ has another value; add them to overwrite to replace it)";
            add(&mut out, "kept", &t.names(Change::Kept), note);
            let note = "  (already in secrets/, not compared)";
            add(&mut out, "present", &t.names(Change::Present), note);
        }
        for s in &self.sources {
            if s.empty.is_empty() && s.skipped.is_empty() {
                continue;
            }
            out.push_str(&format!("not imported from {}\n", s.name));
            add(&mut out, "skipped", &s.skipped, "");
            add(&mut out, "empty", &s.empty, "");
        }
        if !self.line_breaks.is_empty() {
            out.push_str(&format!(
                "line breaks become \\n in {}; the program must turn them back\n",
                self.line_breaks.join(", ")
            ));
        }
        if !self.left.is_empty() {
            out.push_str(&format!("not in the plan: {}\n", self.left.join(", ")));
        }
        out
    }

    /// What to do with the files that still have the values.
    fn advise(&self, cwd: &Path, root: &Path) {
        let files: Vec<&Source> = self.sources.iter().filter(|s| s.name != "-").collect();
        let committed: Vec<&str> = files
            .iter()
            .filter(|s| s.git == GitState::Committed)
            .map(|s| s.name.as_str())
            .collect();
        if !committed.is_empty() {
            info(&format!(
                "{} was committed to git, so its values stay in the history: rotate them",
                committed.join(", ")
            ));
        }
        if !files.is_empty() {
            info(&format!(
                "the values are still in plain text; when everything works, delete them: rm {}",
                files
                    .iter()
                    .map(|s| {
                        if cwd == root {
                            shell_quote(&s.name)
                        } else {
                            shell_quote(&root.join(&s.name).display().to_string())
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(" ")
            ));
        }
    }

    fn to_json(&self, project: &Project, applied: bool, verified: Option<bool>) -> Value {
        json!({
            "applied": applied,
            "verified": verified,
            "targets": self.targets.iter().map(|t| json!({
                "path": project.show(&t.file),
                "level": t.level,
                "variables": t.values.iter().map(|(name, i)| json!({
                    "name": name,
                    "from": i.from,
                    "old_name": i.old_name,
                    "change": match t.changes[name] {
                        Change::Added => "added",
                        Change::Replaced => "replaced",
                        Change::Same => "same",
                        Change::Kept => "kept",
                        Change::Present => "present",
                    },
                })).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
            "sources": self.sources.iter().map(|s| json!({
                "path": s.name,
                "git": s.git.code(),
                "empty": s.empty,
                "skipped": s.skipped,
            })).collect::<Vec<_>>(),
            "line_breaks": self.line_breaks,
            "not_in_plan": self.left,
        })
    }
}
