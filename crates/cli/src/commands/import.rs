//! `keyko import`: moves the values of `.env` files into secrets/. Whoever plans it, often a coding
//! agent, works with names; the values go from the file to sops and are never shown. The plan
//! comes on stdin, so nothing has to write it to disk.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::*;
use crate::approval::printable;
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

/// What a question lists before it counts instead: agents show few lines of it.
const SHOWN_MOVES: usize = 4;
const SHOWN_NAMES: usize = 4;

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
pub struct Plan {
    pub import: Vec<Entry>,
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
    /// As people name it, with its level when the name does not say it.
    name: String,
    level: String,
    /// The file when the plan was worked out, if there was one. What the user says yes to
    /// depends on it, so another content stops the import.
    seen: Option<String>,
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
        } else if prepared.has(Change::Kept) || prepared.has(Change::Present) {
            info("nothing imported: secrets/ keeps the values it has");
            prepared.advise(cwd, &ctx.project.root);
        } else {
            info("nothing to import: secrets/ already has these values");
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
                "agents cannot import secrets on their own; call the tool import of the MCP server keyko, which asks the user, or without it ask them to run:\n{command}"
            ),
        )
        .with_action(command));
    }
    if !options.yes && !confirm(&format!("Import {}?", count(writes, "value")))? {
        return fail("nothing imported");
    }
    let verified = ctx.apply_import(&Keys::new(&ctx.project), &prepared)?;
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
    pub(super) fn command(&self) -> String {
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

/// A `.env` file of the project.
struct Found {
    name: String,
    git: GitState,
    example: bool,
    vars: Result<Vec<Var>>,
}

/// The project's root and its `.env` files. Works before `keyko init`.
fn find(cwd: &Path) -> (PathBuf, Vec<Found>) {
    let root = match Project::try_find(cwd) {
        Ok(Some(p)) => p.root,
        _ => git_in(cwd, &["rev-parse", "--show-toplevel"])
            .map(|out| PathBuf::from(out.trim()))
            .unwrap_or_else(|| cwd.to_path_buf()),
    };
    let files = env_files(&root)
        .into_iter()
        .map(|path| {
            let name = shown(&root, &path);
            Found {
                git: git_state(&root, &name),
                example: path
                    .file_name()
                    .is_some_and(|n| is_example(&n.to_string_lossy())),
                vars: load(&path, &name),
                name,
            }
        })
        .collect();
    (root, files)
}

/// Names that share a value, so whoever plans sees what is reused.
fn repeated(files: &[Found]) -> Vec<Vec<(&str, &Var)>> {
    let mut same: Vec<Vec<(&str, &Var)>> = Vec::new();
    for file in files.iter().filter(|f| !f.example) {
        for var in file.vars.iter().flatten() {
            match same.iter_mut().find(|g| g[0].1.same_secret(var)) {
                Some(group) => group.push((&file.name, var)),
                None => same.push(vec![(&file.name, var)]),
            }
        }
    }
    same.retain(|g| g.len() > 1);
    same
}

/// What a scan finds, as JSON. Never values.
pub(super) fn scan_data(cwd: &Path) -> Value {
    let (_, files) = find(cwd);
    json!({
        "files": files.iter().map(|f| json!({
            "path": f.name,
            "example": f.example,
            "git": f.git.code(),
            "error": f.vars.as_ref().err().map(|e| &e.message),
            "variables": f.vars.iter().flatten().map(|v| json!({
                "name": v.name,
                "line": v.line,
                "empty": v.is_empty(),
                "unclear": v.unclear(),
                "looks_live": v.looks_live(),
            })).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
        "same_value": repeated(&files).iter().map(|g| g.iter().map(|(file, v)| json!({
            "file": file, "name": v.name,
        })).collect::<Vec<_>>()).collect::<Vec<_>>(),
    })
}

/// `--scan`: what the project's `.env` files hold, without values.
fn scan(cwd: &Path) -> Result<()> {
    if crate::output::json() {
        crate::output::print_data(scan_data(cwd));
        return Ok(());
    }
    let (root, files) = find(cwd);
    if files.is_empty() {
        println!("No .env files in {}.", root.display());
        return Ok(());
    }
    for Found {
        name: file,
        git,
        example,
        vars,
    } in &files
    {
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
    for group in repeated(&files) {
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
    /// Imports for an agent once `ask` returns, or only says what would change without it. The
    /// question shows where every value goes, since that decides who can open it.
    pub(super) fn import_for_agent(
        &self,
        plan: &Plan,
        ask: Option<&dyn Fn(String) -> Result<()>>,
    ) -> Result<Value> {
        if plan.import.is_empty() {
            return fail_code("PLAN_INVALID", "the plan imports nothing");
        }
        let mut prepared = self.prepare_import(plan, None)?;
        let report = |p: &Prepared, verb: &str, verified: Option<bool>| {
            let mut data = p.to_json(&self.project, verified.is_some(), verified);
            data["summary"] = json!(if p.writes() == 0 {
                format!("Nothing to import. {}", p.notes())
            } else {
                format!("{verb} {}: {}. {}", p.amount(), p.moves(), p.notes())
            });
            data
        };
        let Some(ask) = ask.filter(|_| prepared.writes() > 0) else {
            return Ok(report(&prepared, "Would import", None));
        };
        let levels_of = |targets: &mut dyn Iterator<Item = &Target>| -> BTreeSet<String> {
            targets.map(|t| t.level.clone()).collect()
        };
        let agents = &self.config().agents;
        let needs_user = prepared.targets.iter().any(|t| {
            !agents.allows_level(&t.level) || t.changes.values().any(|c| *c == Change::Present)
        });
        let keys = if needs_user && !crate::keys::key_in_environment() {
            let keys = Keys::approved(&self.project, levels_of(&mut prepared.targets.iter()));
            // New files need no key; the others have to open.
            keys.can_open(&levels_of(
                &mut prepared.targets.iter().filter(|t| t.file.is_file()),
            ))?;
            keys
        } else {
            Keys::new(&self.project)
        };
        ask(format!(
            "Import {} into the secrets of {}?\n{}\n{}",
            prepared.amount(),
            printable(&self.config().project),
            prepared.moves(),
            prepared.notes()
        ))?;
        for target in &mut prepared.targets {
            self.compare(&keys, target, true)?;
        }
        if prepared.writes() == 0 {
            return Ok(report(&prepared, "", None));
        }
        let verified = self.apply_import(&keys, &prepared)?;
        let mut data = report(&prepared, "Imported", Some(verified));
        let mut next = prepared.leftovers(&self.project.root, &self.project.root);
        next.push("run keyko check; then secrets/ is ready to commit".into());
        data["next"] = json!(next);
        Ok(data)
    }

    /// Reads the files and works out every change, without writing. Reports every problem of the
    /// plan at once.
    fn prepare_import(&self, plan: &Plan, piped: Option<&Zeroizing<String>>) -> Result<Prepared> {
        let root = &self.project.root;
        let mut files: BTreeMap<String, Vec<Var>> = BTreeMap::new();
        let mut entries = plan.import.clone();
        for entry in &mut entries {
            if let Some(text) = piped {
                files.insert(entry.from.clone(), parse(text, "stdin")?);
                continue;
            }
            // Links and `./` go away, so every file has one name and it is the real one.
            let path = inside(root, &root.join(&entry.from), &entry.from)?;
            entry.from = shown(root, &path);
            if !files.contains_key(&entry.from) {
                files.insert(entry.from.clone(), load(&path, &entry.from)?);
            }
        }

        let mut wrong: Vec<String> = Vec::new();
        let mut unclear: Vec<String> = Vec::new();
        let mut targets: BTreeMap<PathBuf, Target> = BTreeMap::new();
        let mut used: BTreeSet<(String, String)> = BTreeSet::new();
        let mut skipped: BTreeSet<(String, String)> = BTreeSet::new();
        let mut line_breaks = Vec::new();
        for entry in &entries {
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
            if self.is_linked(&file) {
                // Its name, and so its level, may not be the ones of the file it changes.
                return fail_code(
                    "INVALID_TARGET",
                    format!(
                        "{} is a symbolic link; import into the file it points to",
                        self.project.show(&file)
                    ),
                );
            }
            let seen = if file.is_file() {
                Some(read(&file)?)
            } else {
                None
            };
            let level = self
                .config()
                .level_of(&self.project.rel(&file))?
                .to_string();
            let rel = self.project.rel(&file);
            let mut name = rel.strip_suffix(".env").unwrap_or(&rel).to_string();
            if name.split('/').next() != Some(level.as_str()) {
                name.push_str(&format!(", level {level}"));
            }
            let target = targets.entry(file.clone()).or_insert_with(|| Target {
                file,
                name,
                level,
                seen,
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
        let keys = Keys::new(&self.project);
        for target in &mut targets {
            self.compare(&keys, target, !crate::keys::is_agent())?;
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
                .filter(|f| {
                    let real = root.join(f).canonicalize();
                    !real.is_ok_and(|real| files.contains_key(&shown(root, &real)))
                })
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

    /// Fills in what changes in a target, by comparing with what it has. When it `must` not, keys
    /// that do not open it leave its names as `Present`.
    fn compare(&self, keys: &Keys, target: &mut Target, must: bool) -> Result<()> {
        self.ensure_file_pq(&target.file)?;
        self.unchanged(target)?;
        let mut names = Vec::new();
        let mut have = None;
        if let Some(text) = &target.seen {
            names = dotenv::names(text);
            if target.values.keys().any(|n| names.contains(n))
                && (must || self.key_for(keys, &target.file).is_ok())
            {
                have = Some(self.decrypt(keys, &target.file)?);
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

    /// Whether a file of secrets/ is a link, or is in a linked directory.
    fn is_linked(&self, file: &Path) -> bool {
        file.ancestors()
            .take_while(|path| *path != self.project.dir)
            .any(Path::is_symlink)
    }

    /// Fails when a target is not what it was when the plan was worked out.
    fn unchanged(&self, target: &Target) -> Result<()> {
        let now = if target.file.is_file() {
            Some(read(&target.file)?)
        } else {
            None
        };
        if now == target.seen && !self.is_linked(&target.file) {
            return Ok(());
        }
        fail_code(
            "TARGET_CHANGED",
            format!(
                "{} changed in the meantime, so nothing was imported; import again to see what would change now",
                self.project.show(&target.file)
            ),
        )
    }

    /// Writes every target, or none. Each is encrypted and opened again before the first write.
    /// False when a level could not be opened to check it.
    fn apply_import(&self, keys: &Keys, prepared: &Prepared) -> Result<bool> {
        self.project.write_sops_yaml()?;
        let sops = self.sops()?;
        let staging =
            tempfile::tempdir().map_err(|e| format!("cannot create a temporary directory: {e}"))?;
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
            let before = if let Some(before) = &target.seen {
                write(&copy, before)?;
                let key = self.key_for(keys, &target.file)?;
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
                Some(before.clone())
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
            match self.key_for(keys, &target.file) {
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
        for target in &prepared.targets {
            self.unchanged(target)?;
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

/// The first names of a list, and how many more there are.
fn few(names: &[String]) -> String {
    match names.len().checked_sub(SHOWN_NAMES) {
        Some(more @ 1..) => format!("{} and {more} more", names[..SHOWN_NAMES].join(", ")),
        _ => names.join(", "),
    }
}

impl Target {
    /// What would be written, or may be when it could not be compared.
    fn writes(&self) -> impl Iterator<Item = &Incoming> {
        self.values
            .iter()
            .filter(|(name, incoming)| match self.changes[*name] {
                Change::Added | Change::Replaced => true,
                Change::Present => incoming.overwrite,
                Change::Same | Change::Kept => false,
            })
            .map(|(_, incoming)| incoming)
    }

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
    /// How many values would be written, as far as whoever compared them could see.
    fn writes(&self) -> usize {
        self.targets.iter().map(|t| t.writes().count()).sum()
    }

    fn has(&self, change: Change) -> bool {
        self.targets
            .iter()
            .any(|t| t.changes.values().any(|c| *c == change))
    }

    fn amount(&self) -> String {
        count(self.writes(), "value")
    }

    /// Where the values go, in one line: `.env -> dev (12), api.env -> production/api (8)`.
    fn moves(&self) -> String {
        let mut moves: BTreeMap<(&str, &str), usize> = BTreeMap::new();
        for t in &self.targets {
            for incoming in t.writes() {
                *moves.entry((&t.name, &incoming.from)).or_default() += 1;
            }
        }
        let text: Vec<String> = if moves.len() <= SHOWN_MOVES {
            moves
                .iter()
                .map(|((to, from), n)| format!("{} -> {} ({n})", printable(from), printable(to)))
                .collect()
        } else {
            // Too many to read: what matters is who will open them.
            let mut levels: BTreeMap<&str, (BTreeSet<&str>, usize)> = BTreeMap::new();
            for t in &self.targets {
                for incoming in t.writes() {
                    let (files, n) = levels.entry(&t.level).or_default();
                    files.insert(&incoming.from);
                    *n += 1;
                }
            }
            levels
                .iter()
                .map(|(level, (files, n))| {
                    format!("{} -> level {level} ({n})", count(files.len(), "file"))
                })
                .collect()
        };
        text.join(", ")
    }

    /// What else to know before saying yes, in one line.
    fn notes(&self) -> String {
        let in_targets = |wanted: &dyn Fn(&Incoming, Change) -> bool| -> Vec<String> {
            self.targets
                .iter()
                .flat_map(|t| {
                    t.values
                        .iter()
                        .filter(|(n, i)| wanted(i, t.changes[*n]))
                        .map(|(n, _)| format!("{n} in {}", printable(&t.name)))
                })
                .collect()
        };
        let replaced =
            in_targets(&|i, c| c == Change::Replaced || (c == Change::Present && i.overwrite));
        let kept = in_targets(&|_, c| c == Change::Kept);
        let present = in_targets(&|i, c| c == Change::Present && !i.overwrite);
        let mut left: Vec<String> = self
            .sources
            .iter()
            .flat_map(|s| {
                let file = printable(&s.name);
                s.skipped.iter().map(move |n| format!("{n} in {file}"))
            })
            .collect();
        left.extend(self.left.iter().map(|f| printable(f)));
        let mut notes = vec![if replaced.is_empty() {
            "Nothing is replaced.".to_string()
        } else {
            format!("Replaces {}.", few(&replaced))
        }];
        if !kept.is_empty() {
            notes.push(format!("secrets/ keeps another value: {}.", few(&kept)));
        }
        if !present.is_empty() {
            notes.push(format!("Already there, not changed: {}.", few(&present)));
        }
        if !left.is_empty() {
            notes.push(format!("Left out: {}.", few(&left)));
        }
        notes.join(" ")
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

    fn advise(&self, cwd: &Path, root: &Path) {
        for step in self.leftovers(cwd, root) {
            info(&step);
        }
    }

    /// What to do with the files that still have the values.
    fn leftovers(&self, cwd: &Path, root: &Path) -> Vec<String> {
        let mut steps = Vec::new();
        let files: Vec<&Source> = self.sources.iter().filter(|s| s.name != "-").collect();
        let committed: Vec<&str> = files
            .iter()
            .filter(|s| s.git == GitState::Committed)
            .map(|s| s.name.as_str())
            .collect();
        if !committed.is_empty() {
            steps.push(format!(
                "{} was committed to git, so its values stay in the history: rotate them",
                committed.join(", ")
            ));
        }
        let mut only_there: Vec<String> = files
            .iter()
            .flat_map(|s| s.skipped.iter().map(move |n| format!("{n} in {}", s.name)))
            .collect();
        for t in &self.targets {
            for (name, i) in t.values.iter().filter(|(_, i)| i.from != "-") {
                if matches!(t.changes[name], Change::Kept | Change::Present) {
                    only_there.push(format!(
                        "{} in {} (secrets/ keeps another value)",
                        i.old_name, i.from
                    ));
                }
            }
        }
        if !only_there.is_empty() {
            steps.push(format!(
                "not imported: {}; before deleting a file, save what you still need from it",
                only_there.join(", ")
            ));
        }
        if !files.is_empty() {
            steps.push(format!(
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
        steps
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
