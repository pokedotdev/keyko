//! `keyko mcp`: keyko's operations as tools for coding agents, over MCP on stdio.
//!
//! Whatever arrives here is an agent. What `[agents]` does not allow, keyko asks the user inside
//! the agent's own interface: with an MCP question (elicitation), or, in Antigravity, which cancels
//! those, with its own permission card for an `allow_<level>` tool. Permissions live in this
//! process's memory, so they end with the agent's session.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::{BufRead, IsTerminal, Read, Write};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::rc::Rc;
use std::sync::mpsc::{Sender, channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::import::Plan;
use super::{Ctx, Operation, read, require_variable};
use crate::approval::{Approver, Kind, Request, question};
use crate::config::{AgentCapability, Project};
use crate::keys::{Keys, set_this_command, shell_quote, this_command};
use crate::{Error, Result, dotenv, fail, fail_code};

/// Protocol versions this speaks, newest first.
const VERSIONS: [&str; 4] = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
/// A permission nobody used for this long ends.
const IDLE: Duration = Duration::from_secs(60 * 60);
/// Nobody reads and answers a question this fast: the agent answered on its own.
const UNSEEN: Duration = Duration::from_millis(200);
/// Bytes kept of each output of a command, and characters returned of it.
const KEEP: usize = 1 << 20;
const RETURN: usize = 30_000;
/// Values shorter than this are too common in any output to hide.
const HIDE_FROM: usize = 6;

const INSTRUCTIONS: &str = "keyko opens this project's encrypted secrets. Use `run` for commands \
that need them, and `names` to see which exist; values are never shown. When a level needs the \
user's permission, keyko asks them here: say first why you need it, and do not retry after a no. \
Errors have a `code`, and an `action` to hand to the user verbatim. Long-running commands, such as \
a development server, belong in the terminal: `keyko run dev -- ...`. To move `.env` files into \
keyko, never open them: use `scan_env_files`, read the code to plan where each goes, try the plan \
with `check_import`, and then call `import`, which asks the user. Decide what you can by yourself. \
Ask only when a mistake would give access to more people or lose a value. What you tell the user \
reads best short and plain: the result first, then the next step.";

pub(super) fn serve(cwd: PathBuf) -> Result<()> {
    if std::io::stdin().is_terminal() {
        return fail(
            "keyko mcp talks to a coding agent, not to a terminal; add it to yours, for example: claude mcp add keyko -- keyko mcp",
        );
    }
    crate::keys::serve_agent();
    let server = Arc::new(Server {
        cwd,
        client: Mutex::default(),
        state: Mutex::default(),
        permissions: Mutex::default(),
        work: Mutex::new(()),
    });
    for line in std::io::stdin().lock().split(b'\n') {
        let Ok(line) = line else { break };
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        match serde_json::from_slice::<Value>(&line) {
            Ok(message) => server.receive(message),
            Err(e) => send(&json!({
                "jsonrpc": "2.0", "id": null,
                "error": { "code": -32700, "message": format!("not JSON: {e}") },
            })),
        }
    }
    // The agent closed: so does everything it started.
    server.stop_commands();
    std::process::exit(0)
}

/// Writes one message; stdout is the protocol, so nothing else in keyko may print here.
fn send(message: &Value) {
    let mut out = std::io::stdout().lock();
    if writeln!(out, "{message}")
        .and_then(|()| out.flush())
        .is_err()
    {
        // Nobody listens any more; reading stdin ends the process.
    }
}

#[derive(Default, Clone)]
struct Client {
    name: String,
    /// It says it can show questions to the user.
    questions: bool,
}

impl Client {
    /// Antigravity says it can show questions, and cancels them unseen. It does ask the user before
    /// each tool, so there every level has a tool of its own.
    fn asks_per_tool(&self) -> bool {
        self.name.contains("antigravity")
    }

    fn can_ask(&self) -> bool {
        self.questions || self.asks_per_tool()
    }
}

/// Requests in progress, by the text of their id.
#[derive(Default)]
struct State {
    running: HashSet<String>,
    cancelled: HashSet<String>,
    /// Process groups of the commands in progress.
    commands: HashMap<String, u32>,
    /// Questions waiting for an answer: the request each belongs to, and who waits.
    questions: HashMap<String, (String, Sender<Value>)>,
    asked: u64,
}

type Permission = (PathBuf, String, Kind);

struct Server {
    /// Where the agent started keyko, for requests that do not name a directory.
    cwd: PathBuf,
    client: Mutex<Client>,
    state: Mutex<State>,
    /// What the user allowed, and when it was last used. Wall-clock time also passes while the
    /// computer sleeps.
    permissions: Mutex<HashMap<Permission, SystemTime>>,
    /// Held while a request works on files or asks; the current directory belongs to its holder.
    work: Mutex<()>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Server {
    fn receive(self: &Arc<Self>, message: Value) {
        let id = message.get("id").filter(|id| !id.is_null()).cloned();
        let params = message.get("params").cloned().unwrap_or(Value::Null);
        let Some(method) = message.get("method").and_then(Value::as_str) else {
            // An answer to one of our questions.
            if let Some(id) = id.as_ref().and_then(Value::as_str)
                && let Some((_, waiting)) = lock(&self.state).questions.remove(id)
            {
                let _ = waiting.send(message);
            }
            return;
        };
        let Some(id) = id else {
            if method == "notifications/cancelled"
                && let Some(request) = params.get("requestId")
            {
                self.cancel(&request.to_string());
            }
            return;
        };
        let result = match method {
            "initialize" => Ok(self.initialize(&params)),
            "ping" => Ok(json!({})),
            "tools/list" => Ok(json!({ "tools": self.tools() })),
            "tools/call" => {
                let server = self.clone();
                lock(&self.state).running.insert(id.to_string());
                std::thread::spawn(move || server.call(id, &params));
                return;
            }
            _ => Err((-32601, format!("unknown method {method}"))),
        };
        respond(&id, result);
    }

    fn initialize(&self, params: &Value) -> Value {
        *lock(&self.client) = Client {
            name: params["clientInfo"]["name"]
                .as_str()
                .unwrap_or_default()
                .to_lowercase(),
            questions: params["capabilities"]["elicitation"]
                .as_object()
                // Before forms and links were told apart, an empty object meant forms.
                .is_some_and(|e| e.is_empty() || e.contains_key("form")),
        };
        let asked = params["protocolVersion"].as_str().unwrap_or_default();
        json!({
            "protocolVersion": VERSIONS.iter().find(|v| **v == asked).unwrap_or(&VERSIONS[0]),
            "capabilities": { "tools": {} },
            "serverInfo": { "name": "keyko", "version": env!("CARGO_PKG_VERSION") },
            "instructions": INSTRUCTIONS,
        })
    }

    fn call(self: Arc<Self>, id: Value, params: &Value) {
        let key = id.to_string();
        let name = params["name"].as_str().unwrap_or_default();
        let args = params.get("arguments").cloned().unwrap_or(json!({}));
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.tool(&key, name, &args)
        }))
        .unwrap_or_else(|_| fail("keyko failed unexpectedly; its log has the details"));
        let cancelled = {
            let mut state = lock(&self.state);
            state.running.remove(&key);
            state.cancelled.remove(&key)
        };
        // Whoever cancelled does not expect an answer.
        if !cancelled {
            respond(&id, Ok(tool_result(result)));
        }
    }

    fn cancel(&self, request: &str) {
        let mut state = lock(&self.state);
        if !state.running.contains(request) {
            return;
        }
        state.cancelled.insert(request.to_string());
        let questions: Vec<String> = state
            .questions
            .iter()
            .filter(|(_, (owner, _))| owner == request)
            .map(|(id, _)| id.clone())
            .collect();
        for id in questions {
            // Dropping its sender wakes the request.
            state.questions.remove(&id);
            send(&json!({
                "jsonrpc": "2.0", "method": "notifications/cancelled",
                "params": { "requestId": id, "reason": "the request was cancelled" },
            }));
        }
        if let Some(group) = state.commands.get(request).copied() {
            std::thread::spawn(move || stop(&[group]));
        }
    }

    fn cancelled(&self, request: &str) -> bool {
        lock(&self.state).cancelled.contains(request)
    }

    fn stop_commands(&self) {
        let groups: Vec<u32> = lock(&self.state).commands.values().copied().collect();
        stop(&groups);
    }

    fn tools(&self) -> Vec<Value> {
        let target = json!({
            "type": "string",
            "description": "A secrets file: `dev`, `<env>/<file>` such as `production/api`, or `auto` for the current branch's.",
        });
        let name = json!({ "type": "string", "description": "The variable's name." });
        let names = |what: &str| json!({ "type": "array", "items": { "type": "string" }, "description": what });
        let plan = json!({
            "type": "array", "minItems": 1,
            "description": "One item per file and target. Every name with a value must be imported or skipped. Lists hold names as the file has them.",
            "items": {
                "type": "object", "required": ["from", "to"], "additionalProperties": false,
                "properties": {
                    "from": { "type": "string", "description": "The `.env` file, from the project's root." },
                    "to": target,
                    "only": names("Import only these."),
                    "skip": names("Leave these out."),
                    "rename": {
                        "type": "object", "additionalProperties": { "type": "string" },
                        "description": "New names, by their name in the file.",
                    },
                    "literal": names("Unclear values to keep exactly as written."),
                    "expand": names("Unclear values where $NAME and backslashes are resolved, as a shell does."),
                    "overwrite": names("Replace these if secrets/ has another value; otherwise it keeps its own."),
                },
            },
        });
        let tool =
            |name: &str, description: &str, hints: Value, props: Value, required: &[&str]| {
                let mut props = props;
                props["directory"] = json!({
                    "type": "string",
                    "description": "The project's directory; by default, where the agent started.",
                });
                json!({
                    "name": name,
                    "description": description,
                    "annotations": hints,
                    "inputSchema": {
                        "type": "object", "properties": props, "required": required,
                        "additionalProperties": false,
                    },
                })
            };
        let reads = json!({ "readOnlyHint": true, "openWorldHint": false });
        let changes =
            json!({ "readOnlyHint": false, "destructiveHint": true, "openWorldHint": false });
        // What makes agents review a call: it runs anything, outside their sandbox.
        let anything =
            json!({ "readOnlyHint": false, "destructiveHint": true, "openWorldHint": true });
        let mut tools = vec![
            tool(
                "status",
                "What keyko sees here (project, key, levels you may use, problems) and the command that fixes each problem.",
                reads.clone(),
                json!({}),
                &[],
            ),
            tool(
                "names",
                "The names of the variables in a secrets file. Never values; needs no key.",
                reads.clone(),
                json!({ "target": target }),
                &["target"],
            ),
            tool(
                "run",
                "Runs a command with a file's secrets as environment variables, and returns its exit code and output with their values hidden. It runs on the user's machine, outside your sandbox.",
                anything.clone(),
                json!({
                    "target": target,
                    "command": {
                        "type": "array", "items": { "type": "string" }, "minItems": 1,
                        "description": "The program and its arguments, not a shell line. To use variables: [\"sh\", \"-c\", \"tool --key \\\"$API_KEY\\\"\"].",
                    },
                }),
                &["target", "command"],
            ),
            tool(
                "scan_env_files",
                "What the project's `.env` files hold: names, which ones are empty, repeated, unclear or look like production keys, and whether git has the file. Never values. Works before the project uses keyko.",
                reads.clone(),
                json!({}),
                &[],
            ),
            tool(
                "check_import",
                "Says what `import` would do with a plan, and every mistake in it. Changes nothing.",
                reads.clone(),
                json!({ "plan": plan }),
                &["plan"],
            ),
            tool(
                "import",
                "Moves values from `.env` files into secrets/, all or nothing, without showing them. It always asks the user: first try the plan with check_import, and tell them in chat what goes where. The `.env` files stay as they are.",
                changes.clone(),
                json!({ "plan": plan }),
                &["plan"],
            ),
            tool(
                "set_random",
                "Sets a variable to a new random value, which nobody sees. Creates the file if it is missing.",
                changes.clone(),
                json!({
                    "target": target, "name": name,
                    "bytes": {
                        "type": "integer", "minimum": 16, "maximum": 1024, "default": 32,
                        "description": "Random bytes, written in hexadecimal.",
                    },
                }),
                &["target", "name"],
            ),
            tool(
                "unset",
                "Removes a variable from a secrets file.",
                changes.clone(),
                json!({ "target": target, "name": name }),
                &["target", "name"],
            ),
            tool(
                "sync",
                "Saves a secrets file to its Dokploy application. Returns the names that change, never values.",
                anything,
                json!({
                    "target": target,
                    "dry_run": { "type": "boolean", "description": "Only compare." },
                    "deploy": { "type": "boolean", "description": "Redeploy the application too." },
                }),
                &["target"],
            ),
        ];
        if lock(&self.client).asks_per_tool()
            && let Ok(project) = Project::find(&self.cwd)
        {
            for (tool_name, level, kind) in permission_tools(&project) {
                let what = match kind {
                    Kind::Secrets => format!("use {level} secrets (run, set and unset)"),
                    Kind::Sync => format!("sync {level} secrets to Dokploy"),
                };
                tools.push(tool(
                    &tool_name,
                    &format!(
                        "Asks the user to let you {what} until this session ends. Call it when keyko says so, after saying why you need it."
                    ),
                    changes.clone(),
                    json!({}),
                    &[],
                ));
            }
        }
        tools
    }

    /// Runs a tool. Its value goes to the agent as JSON.
    fn tool(self: &Arc<Self>, request: &str, name: &str, args: &Value) -> Result<Value> {
        let guard = lock(&self.work);
        if self.cancelled(request) {
            return fail("cancelled");
        }
        let text = |key: &str| {
            args[key]
                .as_str()
                .ok_or_else(|| Error::new("USAGE", format!("{name} needs {key}, a text")))
        };
        let flag = |key: &str| args[key].as_bool().unwrap_or(false);
        let directory = match args["directory"].as_str() {
            Some(dir) => self.cwd.join(dir),
            None => self.cwd.clone(),
        };
        let directory = directory
            .canonicalize()
            .map_err(|e| format!("cannot open {}: {e}", directory.display()))?;
        // Targets may be paths, relative to it.
        std::env::set_current_dir(&directory)
            .map_err(|e| format!("cannot open {}: {e}", directory.display()))?;
        if name == "scan_env_files" {
            return Ok(super::import::scan_data(&directory));
        }
        if name == "status" {
            let client = lock(&self.client).clone();
            let mut status = super::doctor::data(&directory, client.can_ask());
            status["allowed_by_the_user"] = json!(self.allowed(&directory));
            return Ok(status);
        }
        let asker = Rc::new(Asker {
            server: self.clone(),
            request: request.to_string(),
        });
        let ctx = Ctx {
            approver: Some(asker.clone()),
            ..Ctx::new(Project::find(&directory)?)
        };
        let as_command = |parts: &[&str]| {
            let quoted: Vec<String> = parts.iter().map(|p| shell_quote(p)).collect();
            set_this_command(format!("keyko {}", quoted.join(" ")));
        };
        match name {
            "names" => {
                let file = ctx.existing(text("target")?)?;
                Ok(json!({ "names": dotenv::names(&read(&file)?) }))
            }
            "run" => {
                let target = text("target")?;
                let cmd: Vec<String> = serde_json::from_value(args["command"].clone())
                    .ok()
                    .filter(|c: &Vec<String>| c.first().is_some_and(|p| !p.is_empty()))
                    .ok_or_else(|| {
                        Error::new(
                            "USAGE",
                            "run needs command, a list with a program and its arguments",
                        )
                    })?;
                let mut line = vec!["run", target, "--"];
                line.extend(cmd.iter().map(String::as_str));
                as_command(&line);
                let (mut command, secrets) = ctx.prepare_run(target, false, &cmd)?;
                command.current_dir(&directory);
                drop(guard);
                self.execute(request, command, &cmd[0], &secrets)
            }
            "set_random" => {
                let (target, name) = (text("target")?, text("name")?);
                let bytes = args["bytes"].as_u64().unwrap_or(32);
                if !(16..=1024).contains(&bytes) {
                    return fail_code("USAGE", "bytes must be between 16 and 1024");
                }
                as_command(&["set", target, name, "--random", &bytes.to_string()]);
                let file = ctx.resolve(target)?;
                require_variable(name)?;
                let keys = if file.is_file() {
                    ctx.ensure_file_pq(&file)?;
                    ctx.authorize(&file, Operation::Set(name))?.0
                } else {
                    Keys::new(&ctx.project)
                };
                let value = Zeroizing::new(super::random_hex(bytes as usize)?);
                ctx.set_value(&keys, &file, name, &value)?;
                Ok(json!({ "set": name, "file": ctx.project.show(&file) }))
            }
            "unset" => {
                let (target, name) = (text("target")?, text("name")?);
                as_command(&["unset", target, name]);
                ctx.unset(target, name)?;
                Ok(json!({ "removed": name }))
            }
            "sync" => {
                let target = text("target")?;
                let (dry_run, deploy) = (flag("dry_run"), flag("deploy"));
                let mut line = vec!["sync", target];
                line.extend(dry_run.then_some("--dry-run"));
                line.extend(deploy.then_some("--deploy"));
                as_command(&line);
                let changes = ctx.sync(target, dry_run, true, deploy)?;
                Ok(json!({
                    "changes": changes,
                    "saved": !dry_run && !changes.is_empty(),
                    "deploying": deploy && !dry_run,
                }))
            }
            "check_import" | "import" => {
                let plan = Plan {
                    import: serde_json::from_value(args["plan"].clone()).map_err(|e| {
                        Error::new("PLAN_INVALID", format!("the plan is not valid: {e}"))
                    })?,
                };
                set_this_command(plan.command());
                let ask = |question: String| {
                    // Reaching this means the user accepted the call in the agent's own card.
                    if lock(&self.client).asks_per_tool() {
                        return Ok(());
                    }
                    asker.ask("this import", &question, json!({})).map(|_| ())
                };
                ctx.import_for_agent(&plan, (name == "import").then_some(&ask))
            }
            _ => {
                let found = permission_tools(&ctx.project)
                    .into_iter()
                    .find(|(tool, ..)| tool == name);
                match found {
                    // Reaching this means the user accepted the call in the agent's own card.
                    Some((_, level, kind)) if lock(&self.client).asks_per_tool() => {
                        self.permit([(ctx.project.root.clone(), level.clone(), kind)]);
                        Ok(json!({ "allowed": level }))
                    }
                    _ => fail_code("USAGE", format!("there is no tool {name}")),
                }
            }
        }
    }

    /// Runs a command to its end and returns its output, without the secrets it was given.
    fn execute(
        &self,
        request: &str,
        mut command: Command,
        program: &str,
        secrets: &str,
    ) -> Result<Value> {
        let mut child = command
            // keyko inside it is under an agent too, whatever this process's environment says.
            .env("KEYKO_AGENT", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0)
            .spawn()
            .map_err(|e| Error::new("EXEC_FAILED", format!("cannot run {program}: {e}")))?;
        {
            let mut state = lock(&self.state);
            state.commands.insert(request.to_string(), child.id());
            if state.cancelled.contains(request) {
                let group = child.id();
                std::thread::spawn(move || stop(&[group]));
            }
        }
        let out = Output::collect(child.stdout.take());
        let err = Output::collect(child.stderr.take());
        let status = child.wait();
        lock(&self.state).commands.remove(request);
        let status = status.map_err(|e| format!("cannot wait for {program}: {e}"))?;
        // What it left in the background may hold the output open: do not wait for that.
        let deadline = Instant::now() + Duration::from_secs(1);
        while !(out.ended() && err.ended()) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        Ok(json!({
            "exit_code": status.code(),
            "signal": status.signal(),
            "stdout": out.text(secrets),
            "stderr": err.text(secrets),
        }))
    }

    /// The levels of the project here that the user allowed, for `status`.
    fn allowed(&self, directory: &Path) -> Vec<String> {
        let Ok(project) = Project::find(directory) else {
            return Vec::new();
        };
        let mut names: Vec<String> = lock(&self.permissions)
            .iter()
            .filter(|((root, ..), used)| *root == project.root && live(**used))
            .map(|((_, level, kind), _)| match kind {
                Kind::Secrets => level.clone(),
                Kind::Sync => format!("sync {level}"),
            })
            .collect();
        names.sort();
        names
    }

    fn permit(&self, permissions: impl IntoIterator<Item = Permission>) {
        let now = SystemTime::now();
        lock(&self.permissions).extend(permissions.into_iter().map(|p| (p, now)));
    }

    /// Whether the user already allowed all of these; using them keeps them alive.
    fn permitted(&self, wanted: &[Permission]) -> bool {
        let mut permissions = lock(&self.permissions);
        permissions.retain(|_, used| live(*used));
        let all = wanted.iter().all(|p| permissions.contains_key(p));
        if all {
            let now = SystemTime::now();
            for p in wanted {
                permissions.insert(p.clone(), now);
            }
        }
        all
    }
}

/// A clock set back ends permissions too.
fn live(used: SystemTime) -> bool {
    used.elapsed().is_ok_and(|idle| idle < IDLE)
}

/// The tools that ask for each level agents may not open: `allow_production`, and
/// `allow_production_sync` in projects that publish to Dokploy.
fn permission_tools(project: &Project) -> Vec<(String, String, Kind)> {
    let agents = &project.config.agents;
    let levels: BTreeSet<String> = project.config.all_levels().into_iter().collect();
    let closed = levels
        .iter()
        .filter(|l| !agents.allows_level(l))
        .map(|l| (format!("allow_{l}"), l.clone(), Kind::Secrets));
    let syncs = project.config.dokploy.is_some() && !agents.allows(AgentCapability::Dokploy);
    let publish = levels
        .iter()
        .filter(|_| syncs)
        .map(|l| (format!("allow_{l}_sync"), l.clone(), Kind::Sync));
    closed.chain(publish).collect()
}

/// Asks the user for one request.
struct Asker {
    server: Arc<Server>,
    request: String,
}

impl Approver for Asker {
    fn allow(&self, wanted: &Request) -> Result<()> {
        let server = &self.server;
        let permissions: Vec<Permission> = wanted
            .levels
            .iter()
            .map(|l| (wanted.root.clone(), l.clone(), wanted.kind))
            .collect();
        if server.permitted(&permissions) {
            return Ok(());
        }
        let what = format!("{} secrets", wanted.levels.join(", "));
        if lock(&server.client).asks_per_tool() {
            let suffix = match wanted.kind {
                Kind::Secrets => "",
                Kind::Sync => "_sync",
            };
            let tools: Vec<String> = permissions
                .iter()
                .filter(|p| !server.permitted(std::slice::from_ref(p)))
                .map(|(_, level, _)| format!("allow_{level}{suffix}"))
                .collect();
            return fail_code(
                "APPROVAL_REQUIRED",
                format!(
                    "the user has not allowed {what} in this session; say why you need it, call {}, which asks them, and then repeat this",
                    tools.join(" and ")
                ),
            );
        }
        // Accepting with nothing filled in is the usual answer, so nothing is required.
        let once = json!({ "only_once": { "type": "boolean", "title": "Only this command" } });
        if self.ask(&what, &question(wanted), once)?["only_once"] != true {
            server.permit(permissions);
        }
        Ok(())
    }
}

impl Asker {
    /// Shows a question and waits for a yes, with what the user filled in. An error says why there
    /// is none, and what to do for `what` they would allow.
    fn ask(&self, what: &str, question: &str, fields: Value) -> Result<Value> {
        let server = &self.server;
        let refused = |why: &str| {
            Err(Error::new(
                "AGENT_REFUSED",
                format!(
                    "agents need the user's permission for {what}, and {why}; ask the user to run it: {}",
                    this_command()
                ),
            )
            .with_action(this_command()))
        };
        if !lock(&server.client).questions {
            return refused("this agent cannot show them keyko's question");
        }
        let (sender, answer) = channel();
        let id = {
            let mut state = lock(&server.state);
            if state.cancelled.contains(&self.request) {
                return fail("cancelled");
            }
            state.asked += 1;
            let id = format!("keyko-question-{}", state.asked);
            state
                .questions
                .insert(id.clone(), (self.request.clone(), sender));
            id
        };
        let start = Instant::now();
        send(&json!({
            "jsonrpc": "2.0", "id": id, "method": "elicitation/create",
            "params": {
                "message": question,
                "requestedSchema": { "type": "object", "properties": fields },
            },
        }));
        let Ok(answer) = answer.recv() else {
            return fail("cancelled");
        };
        if let Some(error) = answer.get("error") {
            let why = error["message"].as_str().unwrap_or("it gave no reason");
            return refused(&format!(
                "this agent could not show them keyko's question ({why})"
            ));
        }
        if answer["result"]["action"] == "accept" {
            return Ok(answer["result"]["content"].clone());
        }
        if start.elapsed() < UNSEEN {
            return refused("this agent turned keyko's question down without showing it");
        }
        fail_code(
            "APPROVAL_DENIED",
            format!(
                "the user did not allow {what}; do not retry or look for another way, ask them how to go on"
            ),
        )
    }
}

fn respond(id: &Value, result: std::result::Result<Value, (i64, String)>) {
    send(&match result {
        Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
        Err((code, message)) => {
            json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
        }
    });
}

fn tool_result(result: Result<Value>) -> Value {
    let (value, failed) = match result {
        Ok(value) => (value, false),
        Err(e) => (crate::output::error_value(&e), true),
    };
    let text = serde_json::to_string_pretty(&value).expect("JSON values always serialize");
    json!({ "content": [{ "type": "text", "text": text }], "isError": failed })
}

/// Ends process groups: asks first, and insists after a moment.
fn stop(groups: &[u32]) {
    if groups.is_empty() {
        return;
    }
    for (signal, wait) in [("-TERM", 1000), ("-KILL", 0)] {
        for group in groups {
            let _ = Command::new("kill")
                .args([signal, "--", &format!("-{group}")])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        std::thread::sleep(Duration::from_millis(wait));
    }
}

/// The end of what a command writes, read while it runs.
struct Output(Arc<Mutex<(Vec<u8>, usize, bool)>>);

impl Output {
    fn collect(pipe: Option<impl Read + Send + 'static>) -> Output {
        let shared = Arc::new(Mutex::new((Vec::new(), 0, pipe.is_none())));
        if let Some(mut pipe) = pipe {
            let shared = shared.clone();
            std::thread::spawn(move || {
                let mut chunk = [0; 8192];
                while let Ok(n) = pipe.read(&mut chunk) {
                    if n == 0 {
                        break;
                    }
                    let mut kept = lock(&shared);
                    kept.0.extend_from_slice(&chunk[..n]);
                    if kept.0.len() > 2 * KEEP {
                        let extra = kept.0.len() - KEEP;
                        kept.0.drain(..extra);
                        kept.1 += extra;
                    }
                }
                lock(&shared).2 = true;
            });
        }
        Output(shared)
    }

    fn ended(&self) -> bool {
        lock(&self.0).2
    }

    fn text(&self, secrets: &str) -> String {
        let kept = lock(&self.0);
        shown(&String::from_utf8_lossy(&kept.0), secrets, kept.1 > 0)
    }
}

/// Output as the agent sees it: secret values replaced by their names, and only the end when long.
fn shown(output: &str, secrets: &str, cut: bool) -> String {
    let mut values: Vec<(&str, Zeroizing<String>)> = Vec::new();
    for (name, value) in dotenv::pairs(secrets) {
        values.push((name, Zeroizing::new(value.to_string())));
        if value.contains("\\n") {
            // Programs turn it back into line breaks, as in a private key.
            let lines = Zeroizing::new(value.replace("\\n", "\n"));
            values.push((name, Zeroizing::new(lines.trim_end().to_string())));
        }
    }
    values.retain(|(_, value)| value.len() >= HIDE_FROM);
    // A value may contain another.
    values.sort_by_key(|(_, value)| std::cmp::Reverse(value.len()));
    let mut text = output.to_string();
    for (name, value) in values {
        text = text.replace(value.as_str(), &format!("[{name}]"));
    }
    let length = text.chars().count();
    if length <= RETURN && !cut {
        return text;
    }
    let end: String = text.chars().skip(length.saturating_sub(RETURN)).collect();
    format!("[... earlier output left out ...]\n{end}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_hides_values_and_keeps_the_end() {
        let secrets = "TOKEN=abcdef\nURL=https://abcdef@host\nPORT=3000\n";
        assert_eq!(
            shown("t=abcdef u=https://abcdef@host p=3000\n", secrets, false),
            "t=[TOKEN] u=[URL] p=3000\n"
        );
        // A private key, as stored and with its line breaks back.
        let key = "KEY=--begin\\nabc=\\n--end\\n\n";
        for output in ["--begin\\nabc=\\n--end\\n", "--begin\nabc=\n--end\n"] {
            let text = shown(output, key, false);
            assert!(text.starts_with("[KEY]") && !text.contains("abc"), "{text}");
        }
        let long = format!("{}abcdef", "x".repeat(RETURN * 2));
        let text = shown(&long, secrets, false);
        assert!(text.starts_with("[... earlier output left out ...]\nxxx"));
        assert!(text.ends_with("x[TOKEN]"));
    }

    #[test]
    fn permissions_end_after_an_idle_hour() {
        let now = SystemTime::now();
        assert!(live(now - Duration::from_secs(59 * 60)));
        assert!(!live(now - Duration::from_secs(61 * 60)));
        assert!(!live(now + Duration::from_secs(60)));
    }
}
