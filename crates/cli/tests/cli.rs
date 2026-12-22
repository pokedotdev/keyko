//! Runs the keyko binary against throwaway git repositories with throwaway age keys, a fake
//! key server and a fake Dokploy. Needs `sops` on PATH (the Nix dev shell has it); without it the
//! tests are skipped, unless KEYKO_REQUIRE_SOPS=1 (CI) makes that a failure.

mod fake;

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};

use fake::{Fake, Request, serve, serve_with_headers};
use keyko_core::{generate_key, short_public_key};
use serde_json::{Value, json};

fn has_sops() -> bool {
    let found = Command::new("sops")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok();
    if !found && std::env::var_os("KEYKO_REQUIRE_SOPS").is_some() {
        panic!("sops is not installed and KEYKO_REQUIRE_SOPS is set");
    }
    if !found {
        eprintln!("skipping: sops is not installed");
    }
    found
}

struct Key {
    private: String,
    public: String,
}

fn key() -> Key {
    let (private, public) = generate_key();
    Key {
        private: private.to_string(),
        public,
    }
}

#[allow(deprecated)] // Generates legacy X25519 keys to test backwards compatibility.
fn legacy_key() -> Key {
    use age::secrecy::ExposeSecret;
    let identity = age::x25519::Identity::generate();
    let public = identity.to_public().to_string();
    let private = identity.to_string().expose_secret().to_string();
    Key { private, public }
}

struct Repo {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    levels: BTreeMap<&'static str, Key>,
    pages: Key,
    break_glass: Key,
    server: Fake,
    /// Levels the fake key server gives.
    granted: Arc<Mutex<BTreeSet<String>>>,
    /// Level -> keys the fake key server holds.
    held: Arc<Mutex<BTreeMap<String, String>>>,
}

struct Run {
    status: i32,
    stdout: String,
    stderr: String,
}

impl Run {
    fn ok(&self) -> bool {
        self.status == 0
    }
    fn all(&self) -> String {
        format!("{}{}", self.stdout, self.stderr)
    }
}

impl From<Output> for Run {
    fn from(o: Output) -> Run {
        Run {
            status: o.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&o.stdout).into(),
            stderr: String::from_utf8_lossy(&o.stderr).into(),
        }
    }
}

fn key_server(
    granted: Arc<Mutex<BTreeSet<String>>>,
    held: Arc<Mutex<BTreeMap<String, String>>>,
) -> Fake {
    serve(Box::new(move |req: &Request| {
        let granted = granted.lock().unwrap().clone();
        let held = held.lock().unwrap().clone();
        let (path, query) = req.path.split_once('?').unwrap_or((&req.path, ""));
        let given: Vec<&String> = granted.iter().filter(|l| held.contains_key(*l)).collect();
        match path {
            "/v1/access/demo" => (
                200,
                json!({"project": "demo", "login": "alice@example.com", "levels": given})
                    .to_string(),
            ),
            "/v1/keys/demo" => {
                let requested: Vec<&str> = query
                    .strip_prefix("levels=")
                    .unwrap_or("")
                    .split(',')
                    .collect();
                let keys: BTreeMap<&str, &String> = requested
                    .iter()
                    .filter(|l| granted.contains(**l))
                    .filter_map(|l| held.get(*l).map(|k| (*l, k)))
                    .collect();
                if keys.is_empty() {
                    return (
                        403,
                        json!({"error": "alice@example.com may not have that"}).to_string(),
                    );
                }
                (
                    200,
                    json!({"project": "demo", "login": "alice@example.com", "keys": keys})
                        .to_string(),
                )
            }
            _ => (404, "{}".into()),
        }
    }))
}

impl Repo {
    fn new() -> Repo {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        git(&root, &["init", "-q", "-b", "main"]);
        std::fs::create_dir_all(root.join("secrets")).unwrap();
        let levels = BTreeMap::from([("dev", key()), ("preview", key()), ("production", key())]);
        let (pages, break_glass) = (key(), key());
        let granted = Arc::new(Mutex::new(BTreeSet::from([
            "dev".to_string(),
            "preview".to_string(),
            "production".to_string(),
        ])));
        let held = Arc::new(Mutex::new(
            levels
                .iter()
                .map(|(l, k)| (l.to_string(), k.private.clone()))
                .collect(),
        ));
        let server = key_server(granted.clone(), held.clone());
        let repo = Repo {
            _tmp: tmp,
            root,
            levels,
            pages,
            break_glass,
            server,
            granted,
            held,
        };
        repo.write_config("");
        repo
    }

    fn config(&self, extra: &str) -> String {
        format!(
            r#"# A test project.
project = "demo"
break_glass = ["{bg}"]

[levels]
dev = "{dev}"
preview = "{preview}"
production = "{production}"

[machines]
pages = "{pages}"

[[files]]
path = "dev.env"
level = "dev"

[[files]]
path = "ops.env"
level = "production"

[[files]]
path = "production/*"
level = "production"

[[files]]
path = "*"
level = "preview"
machines = ["pages"]

[[branches]]
branch = "main"
env = "production"

[[branches]]
branch = "bs/*"
env = "beta"

[[branches]]
branch = "*"
env = "preview"
{extra}"#,
            bg = self.break_glass.public,
            dev = self.levels["dev"].public,
            preview = self.levels["preview"].public,
            production = self.levels["production"].public,
            pages = self.pages.public,
        )
    }

    fn write_config(&self, extra: &str) {
        std::fs::write(self.root.join("secrets/config.toml"), self.config(extra)).unwrap();
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }

    fn read(&self, rel: &str) -> String {
        std::fs::read_to_string(self.path(rel)).unwrap()
    }

    fn command(&self, args: &[&str], env: &[(&str, &str)]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_keyko"));
        cmd.args(args).current_dir(&self.root);
        for (k, _) in std::env::vars() {
            let strip = ["SOPS_", "KEYKO_", "GITHUB_", "DOKPLOY_", "CF_PAGES"]
                .iter()
                .any(|p| k.starts_with(p))
                || [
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
                    "XDG_CACHE_HOME",
                    "XDG_CONFIG_HOME",
                ]
                .contains(&k.as_str());
            if strip {
                cmd.env_remove(k);
            }
        }
        cmd.env("KEYKO_SERVER", &self.server.url);
        cmd.env("XDG_CACHE_HOME", self.root.join(".xdg-cache"));
        cmd.env("XDG_CONFIG_HOME", self.root.join(".xdg-config"));
        cmd.env(
            "KEYKO_BREAK_GLASS_KEY_FILE",
            self.root.join(".age/none.txt"),
        );
        // Never the developer's own ~/.config/keyko/key.txt.
        cmd.env("KEYKO_KEY_FILE", self.root.join(".age/no-personal-key.txt"));
        cmd.envs(env.iter().copied());
        cmd
    }

    fn run_env(&self, args: &[&str], input: &str, env: &[(&str, &str)]) -> Run {
        let mut child = self
            .command(args, env)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap().into()
    }

    /// Like `run_env`, from another directory (another clone).
    fn run_in(&self, dir: &Path, args: &[&str], input: &str, env: &[(&str, &str)]) -> Run {
        let mut child = self
            .command(args, env)
            .current_dir(dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap().into()
    }

    fn run(&self, args: &[&str]) -> Run {
        self.run_env(args, "", &[])
    }

    fn set_as(&self, target: &str, name: &str, value: &str, env: &[(&str, &str)]) {
        let r = self.run_env(&["set", target, name], value, env);
        assert!(r.ok(), "set {target} {name}: {}", r.stderr);
    }

    fn set(&self, target: &str, name: &str, value: &str) {
        let r = self.run_env(&["set", target, name], value, &[]);
        assert!(r.ok(), "set {target} {name}: {}", r.stderr);
    }

    /// A variable's value as the file's command sees it.
    fn value(&self, target: &str, name: &str, env: &[(&str, &str)]) -> Run {
        self.run_env(
            &[
                "run",
                target,
                "--",
                "sh",
                "-c",
                &format!("printf %s \"${name}\""),
            ],
            "",
            env,
        )
    }

    fn requests(&self) -> Vec<String> {
        self.server
            .requests
            .lock()
            .unwrap()
            .iter()
            .map(|r| r.path.clone())
            .collect()
    }
}

fn git(root: &Path, args: &[&str]) {
    assert!(
        Command::new("git")
            .args(args)
            .current_dir(root)
            .status()
            .unwrap()
            .success()
    );
}

#[test]
fn maps_branches_to_environments_first_match_first() {
    let repo = Repo::new();
    assert_eq!(repo.run(&["env", "main"]).stdout.trim(), "production");
    assert_eq!(repo.run(&["env", "bs/boss-fight"]).stdout.trim(), "beta");
    assert_eq!(repo.run(&["env", "fix/typo"]).stdout.trim(), "preview");
    assert_eq!(
        repo.run_env(&["env"], "", &[("CF_PAGES_BRANCH", "bs/x")])
            .stdout
            .trim(),
        "beta"
    );
    assert_eq!(repo.run(&["env"]).stdout.trim(), "production");
}

#[test]
fn sets_runs_and_never_prints_values() {
    if !has_sops() {
        return;
    }
    let repo = Repo::new();
    let created = repo.run_env(
        &["set", "production/api", "DATABASE_URL"],
        "postgres://x y\n",
        &[],
    );
    assert!(created.ok(), "{}", created.stderr);
    assert!(
        repo.run(&["set", "production/api", "TOKEN", "--random", "32"])
            .ok()
    );
    assert!(
        !repo
            .run(&["set", "production/api", "TOKEN", "--random", "8"])
            .ok()
    );
    let changed = repo.run_env(
        &["set", "production/api", "DATABASE_URL"],
        "postgres://z",
        &[],
    );
    assert!(changed.ok(), "{}", changed.stderr);
    assert!(
        !repo
            .run_env(&["set", "production/api", "X"], "a\nb\n", &[])
            .ok()
    );
    assert!(
        !repo
            .run_env(&["set", "production/api", "sops_x"], "a", &[])
            .ok()
    );
    for r in [&created, &changed] {
        assert!(!r.all().contains("postgres://"));
    }
    let file = repo.read("secrets/production/api.env");
    assert!(!file.contains("postgres://"));
    assert!(file.lines().any(|l| l.starts_with("DATABASE_URL=ENC[")));
    assert_eq!(
        repo.run(&["names", "production/api"]).stdout,
        "DATABASE_URL\nTOKEN\n"
    );
    assert!(
        repo.read("secrets/.sops.yaml")
            .contains("Generated by keyko")
    );

    let script = r#"test "$DATABASE_URL" = "postgres://z" && test ${#TOKEN} -eq 64 && echo "$1""#;
    let r = repo.run(&[
        "run",
        "production/api",
        "--",
        "sh",
        "-c",
        script,
        "sh",
        "a b",
    ]);
    assert!(r.ok(), "{}", r.stderr);
    assert_eq!(r.stdout, "a b\n");
    // The fetched level key reaches sops only, not the command.
    let r = repo.run(&[
        "run",
        "production/api",
        "--",
        "sh",
        "-c",
        "test -z \"$SOPS_AGE_KEY\"",
    ]);
    assert!(r.ok(), "{}", r.stderr);
    assert!(
        repo.requests()
            .iter()
            .all(|p| p.starts_with("/v1/keys/demo?levels=production"))
    );
    assert!(repo.run(&["unset", "production/api", "TOKEN"]).ok());
    assert_eq!(
        repo.run(&["names", "production/api"]).stdout,
        "DATABASE_URL\n"
    );
}

#[test]
fn asks_only_for_dev_under_claude_code() {
    if !has_sops() {
        return;
    }
    let repo = Repo::new();
    repo.set("dev", "GITHUB_PACKAGES_TOKEN", "ghp_test");
    repo.set("production/api", "SECRET", "s");
    repo.server.requests.lock().unwrap().clear();
    let agent = [("CLAUDECODE", "1")];
    assert_eq!(
        repo.value("dev", "GITHUB_PACKAGES_TOKEN", &agent).stdout,
        "ghp_test"
    );
    let denied = repo.run_env(&["run", "production/api", "--", "true"], "", &agent);
    assert!(!denied.ok());
    assert!(
        denied
            .stderr
            .contains("agents can only open dev-level files")
    );
    assert!(!repo.run_env(&["edit", "dev"], "", &agent).ok());
    assert!(
        !repo
            .run_env(&["rotate-level", "dev", "--yes", "--out", "x"], "", &agent)
            .ok()
    );
    assert_eq!(repo.requests(), ["/v1/keys/demo?levels=dev"]);
    // Nor does it fall back to the break-glass key.
    std::fs::create_dir_all(repo.path(".age")).unwrap();
    std::fs::write(repo.path(".age/bg.txt"), &repo.break_glass.private).unwrap();
    let bg = repo.path(".age/bg.txt");
    let env = [
        ("CLAUDECODE", "1"),
        ("KEYKO_BREAK_GLASS_KEY_FILE", bg.to_str().unwrap()),
        ("KEYKO_SERVER", "http://127.0.0.1:9"),
    ];
    assert!(!repo.run_env(&["run", "dev", "--", "true"], "", &env).ok());
}

#[test]
fn reads_sops_age_key_from_the_environment_as_pages_and_ci_do() {
    if !has_sops() {
        return;
    }
    let repo = Repo::new();
    repo.set("beta/pages", "CHANNEL", "production");
    repo.set("production/api", "SECRET", "s");
    let pages = [
        ("SOPS_AGE_KEY", repo.pages.private.as_str()),
        ("KEYKO_SERVER", "off"),
    ];
    assert_eq!(
        repo.value("beta/pages", "CHANNEL", &pages).stdout,
        "production"
    );
    assert!(
        !repo
            .run_env(&["run", "production/api", "--", "true"], "", &pages)
            .ok()
    );
    // auto picks the Pages file of the branch's environment.
    let env = [pages[0], pages[1], ("CF_PAGES_BRANCH", "bs/thing")];
    assert_eq!(repo.value("auto", "CHANNEL", &env).stdout, "production");
    // Without the file only --optional runs the command, with the platform's variables.
    let main = [("CF_PAGES_BRANCH", "main"), ("KEEP", "platform")];
    assert!(!repo.run_env(&["run", "auto", "--", "true"], "", &main).ok());
    let r = repo.run_env(
        &["run", "auto", "--optional", "--", "sh", "-c", "echo $KEEP"],
        "",
        &main,
    );
    assert!(r.ok(), "{}", r.stderr);
    assert_eq!(r.stdout, "platform\n");
    assert!(repo.requests().is_empty() || repo.requests().iter().all(|p| !p.contains("main")));
}

#[test]
fn uses_the_key_server_then_the_break_glass_key() {
    if !has_sops() {
        return;
    }
    let repo = Repo::new();
    repo.set("production/api", "SECRET", "s");
    repo.granted.lock().unwrap().remove("production");
    let denied = repo.run(&["run", "production/api", "--", "true"]);
    assert!(!denied.ok());
    assert!(denied.stderr.contains("may not have"), "{}", denied.stderr);
    let who = repo.run(&["whoami"]);
    assert_eq!(
        who.stdout,
        "login: alice@example.com\nproject: demo\nlevels: dev, preview\n"
    );
    std::fs::create_dir_all(repo.path(".age")).unwrap();
    std::fs::write(
        repo.path(".age/key.txt"),
        format!("# bg\n{}\n", repo.break_glass.private),
    )
    .unwrap();
    // The default break-glass file is .age/key.txt in the main checkout.
    let mut cmd = repo.command(
        &[
            "run",
            "production/api",
            "--",
            "sh",
            "-c",
            "printf %s $SECRET",
        ],
        &[("KEYKO_SERVER", "http://127.0.0.1:9")],
    );
    cmd.env_remove("KEYKO_BREAK_GLASS_KEY_FILE");
    let r: Run = cmd.output().unwrap().into();
    assert!(r.ok(), "{}", r.stderr);
    assert_eq!(r.stdout, "s");
    assert!(r.stderr.contains("cannot reach the key server"));
    // No key server at all: straight to the break-glass key.
    let mut cmd = repo.command(
        &["run", "production/api", "--", "true"],
        &[("KEYKO_SERVER", "off")],
    );
    cmd.env_remove("KEYKO_BREAK_GLASS_KEY_FILE");
    assert!(cmd.status().unwrap().success());
    // Nothing keyko fetched was left on disk.
    let level_key = &repo.levels["production"].private;
    let mut leaked = Vec::new();
    walk(&repo.root, &mut |p| {
        if std::fs::read_to_string(p).is_ok_and(|t| t.contains(level_key.as_str())) {
            leaked.push(p.to_path_buf());
        }
    });
    assert!(leaked.is_empty(), "{leaked:?}");
}

#[test]
fn rekeys_files_only_the_break_glass_key_opens_when_the_server_grants_levels() {
    if !has_sops() {
        return;
    }
    let repo = Repo::new();
    // Mid-migration: the files were encrypted before the levels existed, so only the
    // break-glass key and machines open them (here, a level key nobody holds stands in).
    let before = key();
    let config = repo.config("");
    let mut old = config.clone();
    for level in repo.levels.values() {
        old = old.replace(&level.public, &before.public);
    }
    std::fs::write(repo.path("secrets/config.toml"), &old).unwrap();
    repo.set("beta/pages", "DATABASE_URL", "x");
    repo.set("production/api", "SECRET", "s");
    std::fs::write(repo.path("secrets/config.toml"), &config).unwrap();
    std::fs::create_dir_all(repo.path(".age")).unwrap();
    std::fs::write(
        repo.path(".age/key.txt"),
        format!("# bg\n{}\n", repo.break_glass.private),
    )
    .unwrap();
    let bg = repo.path(".age/key.txt");
    let bg = [("KEYKO_BREAK_GLASS_KEY_FILE", bg.to_str().unwrap())];
    // The server grants every level, yet its keys open none of the files.
    let r = repo.run_env(&["rekey"], "", &bg);
    assert!(r.ok(), "{}", r.stderr);
    assert!(
        repo.requests()
            .iter()
            .any(|p| p.starts_with("/v1/keys/demo"))
    );
    // Now the level keys open them, with no break-glass key around.
    assert_eq!(repo.value("beta/pages", "DATABASE_URL", &[]).stdout, "x");
    assert_eq!(repo.value("production/api", "SECRET", &[]).stdout, "s");
    assert!(repo.run(&["check"]).ok());
    // Claude Code never gets the break-glass key, even for files it could otherwise open.
    std::fs::write(repo.path("secrets/config.toml"), &old).unwrap();
    repo.set("dev", "A", "1");
    std::fs::write(repo.path("secrets/config.toml"), &config).unwrap();
    let agent = [bg[0], ("CLAUDECODE", "1")];
    let r = repo.run_env(&["merge-fix", "dev"], "", &agent);
    assert!(!r.ok(), "{}", r.all());
    let r = repo.run_env(&["merge-fix", "dev"], "", &bg);
    assert!(r.ok(), "{}", r.stderr);
}

#[test]
fn asks_magic_dns_for_tailnet_names_the_system_cannot_resolve() {
    let repo = Repo::new();
    let (dns, asked) = fake::dns();
    let port = repo.server.url.rsplit(':').next().unwrap();
    let server = format!("http://keyko.keyko-test-no-such-tailnet.ts.net:{port}");
    let env = [
        ("KEYKO_SERVER", server.as_str()),
        ("KEYKO_MAGIC_DNS", dns.as_str()),
        ("KEYKO_ALLOW_INSECURE_HTTP", "1"),
    ];
    let r = repo.run_env(&["whoami"], "", &env);
    assert!(r.ok(), "{}", r.stderr);
    assert!(
        r.stdout.contains("login: alice@example.com"),
        "{}",
        r.stdout
    );
    assert!(
        asked
            .lock()
            .unwrap()
            .iter()
            .all(|n| n == "keyko.keyko-test-no-such-tailnet.ts.net")
    );
    // Neither resolver knows it: the error says both were asked.
    let closed = {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.local_addr().unwrap().to_string()
    };
    let env = [
        ("KEYKO_SERVER", server.as_str()),
        ("KEYKO_MAGIC_DNS", closed.as_str()),
        ("KEYKO_ALLOW_INSECURE_HTTP", "1"),
    ];
    let r = repo.run_env(&["whoami"], "", &env);
    assert!(!r.ok());
    assert!(r.stderr.contains("MagicDNS"), "{}", r.stderr);
}

fn walk(dir: &Path, f: &mut dyn FnMut(&Path)) {
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        let p = entry.path();
        if p.is_dir() {
            walk(&p, f);
        } else {
            f(&p);
        }
    }
}

#[test]
fn checks_encryption_recipients_and_environments() {
    if !has_sops() {
        return;
    }
    let repo = Repo::new();
    repo.set("dev", "A", "1");
    repo.set("beta/pages", "B", "2");
    let r = repo.run(&["check"]);
    assert!(r.ok(), "{}", r.stderr);
    // check needs no key and no server.
    let offline = repo.run_env(&["check"], "", &[("KEYKO_SERVER", "http://127.0.0.1:9")]);
    assert!(offline.ok());

    std::fs::write(repo.path("secrets/beta/leak.env"), "A=plain\n").unwrap();
    assert!(
        repo.run(&["check"])
            .stderr
            .contains("secrets/beta/leak.env is not encrypted")
    );
    std::fs::remove_file(repo.path("secrets/beta/leak.env")).unwrap();

    std::fs::write(repo.path("secrets/notes.txt"), "x").unwrap();
    assert!(
        repo.run(&["check"])
            .stderr
            .contains("secrets/notes.txt is not an encrypted .env file")
    );
    std::fs::remove_file(repo.path("secrets/notes.txt")).unwrap();

    repo.set("ghost/pages", "A", "b");
    assert!(
        repo.run(&["check"])
            .stderr
            .contains("secrets/ghost/ is not in [[branches]]")
    );
    std::fs::remove_dir_all(repo.path("secrets/ghost")).unwrap();

    // secrets/recovery/ holds recovery files: not an environment, not stray, never a target.
    std::fs::create_dir_all(repo.path("secrets/recovery")).unwrap();
    std::fs::write(repo.path("secrets/recovery/alice.age"), "x").unwrap();
    let r = repo.run(&["check"]);
    assert!(r.ok(), "{}", r.stderr);
    std::fs::write(repo.path("secrets/recovery/notes.txt"), "x").unwrap();
    assert!(
        repo.run(&["check"])
            .stderr
            .contains("secrets/recovery/notes.txt is not an encrypted .env file")
    );
    let set = repo.run(&["set", "recovery/api", "A", "--random", "16"]);
    assert!(!set.ok());
    assert!(
        set.stderr.contains("reserves for recovery files"),
        "{}",
        set.stderr
    );
    std::fs::remove_dir_all(repo.path("secrets/recovery")).unwrap();

    // A new machine key: the files and .sops.yaml are stale until rekey.
    let ci = key();
    let config = repo
        .config("")
        .replace("machines = [\"pages\"]", "machines = [\"pages\", \"ci\"]")
        .replace(
            &format!("pages = \"{}\"", repo.pages.public),
            &format!("pages = \"{}\"\nci = \"{}\"", repo.pages.public, ci.public),
        );
    std::fs::write(repo.path("secrets/config.toml"), config).unwrap();
    let stale = repo.run(&["check"]);
    assert!(
        stale
            .stderr
            .contains("secrets/beta/pages.env is not encrypted for its recipients"),
        "{}",
        stale.stderr
    );
    assert!(stale.stderr.contains(".sops.yaml does not match"));
    assert!(!stale.stderr.contains("dev.env is not"));
    let rekey = repo.run(&["rekey"]);
    assert!(rekey.ok(), "{}", rekey.stderr);
    assert!(repo.run(&["check"]).ok());
    let ci_env = [("SOPS_AGE_KEY", ci.private.as_str())];
    assert_eq!(repo.value("beta/pages", "B", &ci_env).stdout, "2");
    let recipients = repo.run(&["recipients", "beta/pages"]).stdout;
    assert!(
        recipients.contains(&format!("{}  (machine ci)", short_public_key(&ci.public))),
        "{recipients}"
    );
    assert!(recipients.contains("(level preview)") && recipients.contains("(break-glass)"));
    let full_recipients = repo.run(&["recipients", "--full", "beta/pages"]).stdout;
    assert!(
        full_recipients.contains(&format!("{}  (machine ci)", ci.public)),
        "{full_recipients}"
    );
}

#[test]
fn revokes_a_key_with_new_data_keys_and_lists_what_it_could_read() {
    if !has_sops() {
        return;
    }
    let repo = Repo::new();
    repo.set("beta/pages", "DATABASE_URL", "x");
    repo.set("dev", "A", "1");
    let old = repo.read("secrets/beta/pages.env");
    let refused = repo.run(&["revoke", &repo.pages.public]);
    assert!(!refused.ok());
    assert!(refused.stderr.contains("remove"));
    repo.write_config("");
    let without = repo
        .config("")
        .replace("machines = [\"pages\"]", "")
        .replace(&format!("pages = \"{}\"", repo.pages.public), "");
    std::fs::write(repo.path("secrets/config.toml"), without).unwrap();
    let r = repo.run(&["revoke", &repo.pages.public]);
    assert!(r.ok(), "{}", r.stderr);
    assert_eq!(
        r.stdout,
        "The key could open these values, which stay readable in git history. Rotate them:\nsecrets/beta/pages.env:\n  DATABASE_URL\n"
    );
    assert!(
        !repo
            .run(&["recipients"])
            .stdout
            .contains(&short_public_key(&repo.pages.public))
    );
    assert!(
        !repo
            .run(&["recipients", "--full"])
            .stdout
            .contains(&repo.pages.public)
    );
    let pages = [("SOPS_AGE_KEY", repo.pages.private.as_str())];
    assert!(
        !repo
            .run_env(&["run", "beta/pages", "--", "true"], "", &pages)
            .ok()
    );
    let data_key = |t: &str| {
        t.lines()
            .find(|l| l.starts_with("sops_age__list_0__map_enc"))
            .map(str::to_string)
    };
    assert_ne!(
        data_key(&old),
        data_key(&repo.read("secrets/beta/pages.env"))
    );
    assert!(repo.run(&["check"]).ok());
}

#[test]
fn re_signs_a_file_merged_by_hand() {
    if !has_sops() {
        return;
    }
    let repo = Repo::new();
    repo.set("production/api", "A", "1");
    repo.set("production/api", "TOKEN", "t");
    let original = repo.read("secrets/production/api.env");
    repo.set("production/api", "EXTRA", "merged");
    let extra = repo
        .read("secrets/production/api.env")
        .lines()
        .find(|l| l.starts_with("EXTRA="))
        .unwrap()
        .to_string();
    // A hand merge: the other side's line next to this side's metadata, so the MAC no longer fits.
    std::fs::write(
        repo.path("secrets/production/api.env"),
        original.replacen("TOKEN=", &format!("{extra}\nTOKEN="), 1),
    )
    .unwrap();
    assert!(!repo.run(&["run", "production/api", "--", "true"]).ok());
    std::fs::write(
        repo.path("secrets/production/api.env"),
        format!("<<<<<<< HEAD\n{original}"),
    )
    .unwrap();
    assert!(
        repo.run(&["merge-fix", "production/api"])
            .stderr
            .contains("conflict markers")
    );
    std::fs::write(
        repo.path("secrets/production/api.env"),
        original.replacen("TOKEN=", &format!("{extra}\nTOKEN="), 1),
    )
    .unwrap();
    let r = repo.run(&["merge-fix", "production/api"]);
    assert!(r.ok(), "{}", r.stderr);
    assert_eq!(repo.value("production/api", "EXTRA", &[]).stdout, "merged");
}

#[test]
fn rotates_a_key_in_a_name_list_without_printing_it() {
    if !has_sops() {
        return;
    }
    let repo = Repo::new();
    repo.set("production/api", "API_PUBLISH_KEYS", "pages=old");
    let add = repo.run(&[
        "pair",
        "add",
        "production/api",
        "API_PUBLISH_KEYS",
        "pages2",
        "beta/pages:BS_PUBLISH_API_KEY",
    ]);
    assert!(add.ok(), "{}", add.stderr);
    assert_eq!(
        repo.run(&["pair", "list", "production/api", "API_PUBLISH_KEYS"])
            .stdout,
        "pages\npages2\n"
    );
    assert!(
        !repo
            .run(&[
                "pair",
                "add",
                "production/api",
                "API_PUBLISH_KEYS",
                "pages2"
            ])
            .ok()
    );
    let list = repo.value("production/api", "API_PUBLISH_KEYS", &[]).stdout;
    let key = list.strip_prefix("pages=old,pages2=").unwrap().to_string();
    assert_eq!(key.len(), 64);
    assert!(!add.all().contains(&key));
    assert_eq!(
        repo.value("beta/pages", "BS_PUBLISH_API_KEY", &[]).stdout,
        key
    );
    assert!(
        repo.run(&[
            "pair",
            "remove",
            "production/api",
            "API_PUBLISH_KEYS",
            "pages"
        ])
        .ok()
    );
    assert_eq!(
        repo.run(&["pair", "list", "production/api", "API_PUBLISH_KEYS"])
            .stdout,
        "pages2\n"
    );
    assert!(
        repo.run(&[
            "pair",
            "remove",
            "production/api",
            "API_PUBLISH_KEYS",
            "pages2"
        ])
        .stderr
        .contains("last key")
    );
    assert!(
        repo.run(&[
            "pair",
            "remove",
            "production/api",
            "API_PUBLISH_KEYS",
            "nope"
        ])
        .stderr
        .contains("has no nope")
    );
}

/// A fake Dokploy with one application and the key server's compose service.
struct FakeDokploy {
    fake: Fake,
    compose_env: Arc<Mutex<String>>,
}

fn dokploy(app_env: &str, compose_env: &str) -> FakeDokploy {
    let app = json!({
        "applicationId": "app1",
        "name": "api",
        "env": app_env,
        "buildArgs": "A=1",
        "buildSecrets": null,
        "createEnvFile": true
    });
    let compose_env = Arc::new(Mutex::new(compose_env.to_string()));
    let state = compose_env.clone();
    let fake = serve(Box::new(move |req: &Request| {
        if req.headers.get("x-api-key").map(String::as_str) != Some("dok") {
            return (401, "{}".into());
        }
        match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/api/application.one?applicationId=app1") => (200, app.to_string()),
            ("GET", "/api/compose.one?composeId=keys1") => (
                200,
                json!({"composeId": "keys1", "name": "keyko", "env": *state.lock().unwrap()})
                    .to_string(),
            ),
            ("POST", "/api/compose.update") => {
                let body: Value = serde_json::from_str(&req.body).unwrap();
                *state.lock().unwrap() = body["env"].as_str().unwrap().to_string();
                (200, "true".into())
            }
            ("POST", _) => (200, "true".into()),
            _ => (404, "{}".into()),
        }
    }));
    FakeDokploy { fake, compose_env }
}

fn posts(d: &FakeDokploy) -> Vec<(String, Value)> {
    d.fake
        .requests
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.method == "POST")
        .map(|r| (r.path.clone(), serde_json::from_str(&r.body).unwrap()))
        .collect()
}

const DOKPLOY: &str = r#"
[dokploy]
url = "http://unused.invalid"

[dokploy.apps]
"production/api.env" = "app1"

[dokploy.key_server]
kind = "compose"
id = "keys1"
"#;

#[test]
fn syncs_to_dokploy_by_name_and_keeps_build_settings() {
    if !has_sops() {
        return;
    }
    let repo = Repo::new();
    repo.write_config(DOKPLOY);
    repo.set("production/api", "DATABASE_URL", "postgres://z");
    repo.set("production/api", "TOKEN", "new");
    repo.set("production/api", "EXTRA", "merged");
    repo.set("beta/pages", "X", "1");
    let d = dokploy("DATABASE_URL=postgres://z\nOLD=1\n\nTOKEN=stale", "");
    let env = [
        ("DOKPLOY_API_KEY", "dok"),
        ("DOKPLOY_URL", d.fake.url.as_str()),
    ];

    let r = repo.run_env(&["check", "--remote"], "", &env);
    assert!(!r.ok());
    assert!(r.stderr.contains("only in git: EXTRA"), "{}", r.stderr);
    assert!(r.stderr.contains("only in Dokploy: OLD"));
    assert!(!r.stderr.contains("TOKEN") && !r.stderr.contains("postgres"));

    let r = repo.run_env(&["sync", "production/api", "--dry-run"], "", &env);
    assert!(r.ok(), "{}", r.stderr);
    for change in ["added EXTRA", "removed OLD", "changed TOKEN"] {
        assert!(r.stderr.contains(change), "{}", r.stderr);
    }
    assert!(
        !r.stderr.contains("DATABASE_URL")
            && !r.stderr.contains("postgres")
            && !r.stderr.contains("stale")
    );
    assert!(posts(&d).is_empty());

    let r = repo.run_env(&["sync", "production/api", "--yes", "--deploy"], "", &env);
    assert!(r.ok(), "{}", r.stderr);
    assert!(!r.all().contains("postgres") && !r.all().contains("stale"));
    let posts = posts(&d);
    assert_eq!(
        posts.iter().map(|(p, _)| p.as_str()).collect::<Vec<_>>(),
        [
            "/api/application.saveEnvironment",
            "/api/application.deploy"
        ]
    );
    let saved = &posts[0].1;
    assert_eq!(saved["applicationId"], "app1");
    assert_eq!(saved["buildArgs"], "A=1");
    assert_eq!(saved["createEnvFile"], true);
    let saved_env = saved["env"].as_str().unwrap();
    assert!(
        saved_env.contains("DATABASE_URL=postgres://z")
            && saved_env.contains("EXTRA=merged")
            && !saved_env.contains("OLD=")
    );

    let r = repo.run_env(&["sync", "beta/pages", "--dry-run"], "", &env);
    assert!(r.stderr.contains("has no Dokploy application"));

    // Without DOKPLOY_API_KEY the credentials come from secrets/ops.env.
    repo.set("ops", "DOKPLOY_API_KEY", "dok");
    repo.set("ops", "DOKPLOY_URL", &d.fake.url);
    let r = repo.run(&["sync", "production/api", "--dry-run"]);
    assert!(r.ok(), "{}", r.stderr);
}

#[test]
fn rotates_a_level_through_the_key_servers_dokploy_service() {
    if !has_sops() {
        return;
    }
    let repo = Repo::new();
    repo.write_config(DOKPLOY);
    repo.set("beta/pages", "R2_TOKEN", "r2");
    repo.set("preview/pages", "OTHER", "o");
    repo.set("production/api", "SECRET", "s");
    let old = repo.levels["preview"].private.clone();
    let d = dokploy(
        "",
        &format!("KEYKO_LISTEN=127.0.0.1:8787\nKEYKO_KEY__DEMO__PREVIEW={old}"),
    );
    let env = [
        ("DOKPLOY_API_KEY", "dok"),
        ("DOKPLOY_URL", d.fake.url.as_str()),
    ];
    let before = repo.read("secrets/production/api.env");

    let r = repo.run_env(&["rotate-level", "preview", "--yes", "--deploy"], "", &env);
    assert!(r.ok(), "{}", r.stderr);
    assert_eq!(
        r.stdout,
        "Level preview could open these values; rotate them if someone lost access:\nsecrets/beta/pages.env:\n  R2_TOKEN\nsecrets/preview/pages.env:\n  OTHER\n"
    );
    assert!(!r.all().contains("AGE-SECRET-KEY"));
    // The new key goes first, the old one stays after it for branches not rekeyed yet.
    let server_env = d.compose_env.lock().unwrap().clone();
    let value = server_env
        .lines()
        .find_map(|l| l.strip_prefix("KEYKO_KEY__DEMO__PREVIEW="))
        .unwrap()
        .to_string();
    let (new, kept) = value.split_once(',').unwrap();
    assert_eq!(kept, old);
    assert!(server_env.contains("KEYKO_LISTEN=127.0.0.1:8787"));
    assert!(posts(&d).iter().any(|(p, _)| p == "/api/compose.deploy"));
    let new_public = keyko_core::public_key_of(new).unwrap();
    assert!(
        repo.read("secrets/config.toml")
            .contains(&format!("preview = \"{new_public}\""))
    );
    assert!(
        repo.read("secrets/config.toml")
            .starts_with("# A test project.")
    );
    assert!(repo.read("secrets/.sops.yaml").contains(&new_public));
    assert_eq!(repo.read("secrets/production/api.env"), before);
    assert!(repo.run(&["check"]).ok());
    let new_env = [("SOPS_AGE_KEY", new)];
    assert_eq!(repo.value("beta/pages", "R2_TOKEN", &new_env).stdout, "r2");
    let old_env = [("SOPS_AGE_KEY", old.as_str())];
    assert!(
        !repo
            .run_env(&["run", "beta/pages", "--", "true"], "", &old_env)
            .ok()
    );
    // Teammates get the new key from the server.
    repo.held
        .lock()
        .unwrap()
        .insert("preview".into(), value.clone());
    assert_eq!(repo.value("preview/pages", "OTHER", &[]).stdout, "o");
}

#[test]
fn creates_break_glass_and_level_keys() {
    let repo = Repo::new();
    let file = repo.path(".age/key.txt");
    let r = repo.run_env(
        &["keygen"],
        "",
        &[("KEYKO_BREAK_GLASS_KEY_FILE", file.to_str().unwrap())],
    );
    assert!(r.ok(), "{}", r.stderr);
    let text = std::fs::read_to_string(&file).unwrap();
    let private = text
        .lines()
        .find(|l| l.starts_with("AGE-SECRET-KEY-"))
        .unwrap();
    assert!(
        r.stdout
            .contains(&keyko_core::public_key_of(private).unwrap())
    );
    assert!(!r.all().contains(private));
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(
        !repo
            .run_env(
                &["keygen"],
                "",
                &[("KEYKO_BREAK_GLASS_KEY_FILE", file.to_str().unwrap())]
            )
            .ok()
    );

    assert!(
        !repo
            .run(&["keygen", "--level", "dev", "--yes", "--out", "x.txt"])
            .ok()
    );
    let out = repo.path("ops-key.txt");
    let r = repo.run(&[
        "keygen",
        "--level",
        "ops",
        "--yes",
        "--out",
        out.to_str().unwrap(),
    ]);
    assert!(r.ok(), "{}", r.stderr);
    assert!(r.stderr.contains("KEYKO_KEY__DEMO__OPS"));
    let private = std::fs::read_to_string(&out)
        .unwrap()
        .lines()
        .last()
        .unwrap()
        .to_string();
    let public = keyko_core::public_key_of(&private).unwrap();
    assert!(
        repo.read("secrets/config.toml")
            .contains(&format!("ops = \"{public}\""))
    );
    assert!(!r.all().contains(&private));

    // A level without a key yet, as in a migration: check says so, keygen --level fills it in.
    let config = repo.read("secrets/config.toml");
    let dev = format!("dev = \"{}\"", repo.levels["dev"].public);
    std::fs::write(
        repo.path("secrets/config.toml"),
        config.replace(&dev, "dev = \"\""),
    )
    .unwrap();
    let r = repo.run(&["check"]);
    assert!(
        r.stderr.contains("level dev has no key yet"),
        "{}",
        r.stderr
    );
    assert!(
        !repo
            .run(&["rotate-level", "dev", "--yes", "--out", "y.txt"])
            .ok()
    );
    let out = repo.path("dev-key.txt");
    let r = repo.run(&[
        "keygen",
        "--level",
        "dev",
        "--yes",
        "--out",
        out.to_str().unwrap(),
    ]);
    assert!(r.ok(), "{}", r.stderr);
    assert!(!repo.read("secrets/config.toml").contains("dev = \"\""));
    let r = repo.run(&["rekey"]);
    assert!(r.ok(), "{}", r.stderr);
    assert!(repo.run(&["check"]).ok());
}

/// A person's key file outside the repository, as `keyko join` writes it.
fn key_file(repo: &Repo, name: &str, key: &Key) -> String {
    let file = repo._tmp.path().join(format!("{name}-key.txt"));
    std::fs::write(&file, format!("# {name}\n{}\n", key.private)).unwrap();
    file.to_str().unwrap().to_string()
}

/// A project where people open every file with their own key: no `[levels]`, no key server.
fn people_config(alice: &Key) -> String {
    format!(
        r#"project = "demo"

[people]
alice = {{ key = "{alice}", levels = ["dev", "preview", "production"] }}

[[files]]
path = "dev.env"
level = "dev"

[[files]]
path = "production/*"
level = "production"

[[files]]
path = "*"
level = "preview"

[[branches]]
branch = "main"
env = "production"

[[branches]]
branch = "*"
env = "preview"
"#,
        alice = alice.public
    )
}

#[test]
fn reads_the_key_file_and_variables_from_before_the_rename() {
    if !has_sops() {
        return;
    }
    let repo = Repo::new();
    let alice = key();
    std::fs::write(repo.path("secrets/config.toml"), people_config(&alice)).unwrap();
    let alice_file = key_file(&repo, "alice", &alice);
    let r = repo.run_env(
        &["set", "dev", "A"],
        "a",
        &[
            ("KEYKO_KEY_FILE", alice_file.as_str()),
            ("KEYKO_SERVER", "off"),
        ],
    );
    assert!(r.ok(), "{}", r.stderr);
    let old = |env: &[(&str, &str)]| {
        let mut cmd = repo.command(&["run", "dev", "--", "sh", "-c", "printf %s \"$A\""], &[]);
        cmd.env_remove("KEYKO_KEY_FILE").env_remove("KEYKO_SERVER");
        Run::from(cmd.envs(env.iter().copied()).output().unwrap())
    };

    // TIERKEY_* variables stand in for KEYKO_*, with a warning.
    let r = old(&[("TIERKEY_KEY_FILE", &alice_file), ("TIERKEY_SERVER", "off")]);
    assert_eq!(r.stdout, "a", "{}", r.stderr);
    assert!(
        r.stderr.contains("TIERKEY_KEY_FILE is now KEYKO_KEY_FILE"),
        "{}",
        r.stderr
    );

    // ~/.config/tierkey/key.txt is used while there is no ~/.config/keyko/key.txt.
    let config = repo._tmp.path().join("config");
    std::fs::create_dir_all(config.join("tierkey")).unwrap();
    std::fs::copy(&alice_file, config.join("tierkey/key.txt")).unwrap();
    let config = config.to_str().unwrap();
    let r = old(&[("XDG_CONFIG_HOME", config), ("KEYKO_SERVER", "off")]);
    assert_eq!(r.stdout, "a", "{}", r.stderr);
}

#[test]
fn people_join_get_added_and_removed_without_a_key_server() {
    if !has_sops() {
        return;
    }
    let repo = Repo::new();
    let alice = key();
    std::fs::write(repo.path("secrets/config.toml"), people_config(&alice)).unwrap();
    let alice_file = key_file(&repo, "alice", &alice);
    let as_alice = [
        ("KEYKO_KEY_FILE", alice_file.as_str()),
        ("KEYKO_SERVER", "off"),
    ];
    for (target, name, value) in [
        ("dev", "A", "a"),
        ("production/api", "P", "p"),
        ("preview/web", "W", "w"),
    ] {
        let r = repo.run_env(&["set", target, name], value, &as_alice);
        assert!(r.ok(), "{}", r.stderr);
    }
    assert_eq!(repo.value("production/api", "P", &as_alice).stdout, "p");
    assert!(repo.run(&["check"]).ok());
    assert!(repo.run(&["recipients", "dev"]).stdout.contains(&format!(
        "{}  (person alice)",
        short_public_key(&alice.public)
    )));
    assert!(
        repo.run(&["recipients", "--full", "dev"])
            .stdout
            .contains(&format!("{}  (person alice)", alice.public))
    );

    // Bob joins: a new key file, and the exact command for a maintainer.
    let bob_file = repo._tmp.path().join("bob/key.txt");
    let as_bob = [
        ("KEYKO_KEY_FILE", bob_file.to_str().unwrap()),
        ("KEYKO_SERVER", "off"),
    ];
    let r = repo.run_env(&["join", "bob"], "", &as_bob);
    assert!(r.ok(), "{}", r.stderr);
    let bob_private = std::fs::read_to_string(&bob_file).unwrap();
    let bob_private = bob_private
        .lines()
        .find(|l| l.starts_with("AGE-SECRET-KEY-"))
        .unwrap();
    let bob_public = keyko_core::public_key_of(bob_private).unwrap();
    let add = format!("keyko people add bob {bob_public} --levels dev");
    assert!(r.stdout.contains(&add), "{}", r.stdout);
    assert!(!r.all().contains(bob_private));
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        std::fs::metadata(&bob_file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    // Joining again keeps the key.
    assert!(
        repo.run_env(&["join", "bob"], "", &as_bob)
            .stdout
            .contains(&add)
    );
    let denied = repo.run_env(&["run", "dev", "--", "true"], "", &as_bob);
    assert!(!denied.ok());
    assert!(
        denied
            .stderr
            .contains("ask a maintainer to run: keyko people add ")
            && denied
                .stderr
                .contains(&format!("{bob_public} --levels dev")),
        "{}",
        denied.stderr
    );

    // Neither Bob nor an agent can add people.
    let args: Vec<&str> = add.split(' ').skip(1).collect();
    let agent = [as_alice[0], as_alice[1], ("CLAUDECODE", "1")];
    let r = repo.run_env(&args, "", &agent);
    assert!(!r.ok());
    assert!(
        r.stderr.contains(&format!("ask the user to run it: {add}")),
        "{}",
        r.stderr
    );

    // Alice runs it: Bob's level files are re-encrypted for him, and only those.
    let prod_before = repo.read("secrets/production/api.env");
    let r = repo.run_env(&args, "", &as_alice);
    assert!(r.ok(), "{}", r.stderr);
    assert!(repo.read("secrets/config.toml").contains(&format!(
        "bob = {{ key = \"{bob_public}\", levels = [\"dev\"] }}"
    )));
    assert_eq!(repo.read("secrets/production/api.env"), prod_before);
    assert!(repo.run(&["check"]).ok());
    assert_eq!(repo.value("dev", "A", &as_bob).stdout, "a");
    let denied = repo.run_env(&["run", "production/api", "--", "true"], "", &as_bob);
    assert!(
        denied
            .stderr
            .contains("bob does not have level production of demo; ask a maintainer to run: keyko people add bob --levels production"),
        "{}",
        denied.stderr
    );
    let who = repo.run_env(&["whoami"], "", &as_bob);
    assert_eq!(who.stdout, "person: bob (levels: dev)\n");

    // An agent with Bob's key gets dev, and the exact command for anything else.
    let agent = [as_bob[0], as_bob[1], ("CLAUDECODE", "1")];
    assert_eq!(repo.value("dev", "A", &agent).stdout, "a");
    let r = repo.run_env(
        &["run", "production/api", "--", "sh", "-c", "echo $P"],
        "",
        &agent,
    );
    assert!(
        r.stderr
            .contains("ask the user to run it: keyko run production/api -- sh -c 'echo $P'"),
        "{}",
        r.stderr
    );

    // More levels, then fewer: the file he loses gets a new data key, and its names are listed.
    let r = repo.run_env(
        &["people", "add", "bob", "--levels", "production"],
        "",
        &as_alice,
    );
    assert!(r.ok(), "{}", r.stderr);
    assert_eq!(repo.value("production/api", "P", &as_bob).stdout, "p");
    let list = repo.run_env(&["people"], "", &as_alice).stdout;
    assert!(list.contains("dev, preview, production  (you)"), "{list}");
    assert!(
        list.contains(&format!(
            "bob    {}  dev, production\n",
            short_public_key(&bob_public)
        )),
        "{list}"
    );
    let full_list = repo.run_env(&["people", "--full"], "", &as_alice).stdout;
    assert!(
        full_list.contains(&format!("bob    {bob_public}  dev, production\n")),
        "{full_list}"
    );
    assert_eq!(
        repo.run_env(&["people", "list", "--full"], "", &as_alice)
            .stdout,
        full_list
    );
    let data_key = |t: &str| {
        t.lines()
            .find(|l| l.starts_with("sops_age__list_0__map_enc"))
            .map(str::to_string)
    };
    let before = repo.read("secrets/production/api.env");
    let r = repo.run_env(
        &["people", "remove", "bob", "--levels", "production"],
        "",
        &as_alice,
    );
    assert!(r.ok(), "{}", r.stderr);
    assert_eq!(
        r.stdout,
        "bob could open these values, which stay readable in git history. Rotate them at their source if bob should lose access:\nsecrets/production/api.env:\n  P\n"
    );
    assert_ne!(
        data_key(&before),
        data_key(&repo.read("secrets/production/api.env"))
    );
    assert!(
        !repo
            .run_env(&["run", "production/api", "--", "true"], "", &as_bob)
            .ok()
    );
    assert_eq!(repo.value("dev", "A", &as_bob).stdout, "a");
    assert_eq!(repo.value("production/api", "P", &as_alice).stdout, "p");
    assert!(repo.run(&["check"]).ok());

    // A new key for Bob (a new laptop): the old one no longer opens anything.
    let laptop = key();
    let laptop_file = key_file(&repo, "laptop", &laptop);
    let r = repo.run_env(&["people", "add", "bob", &laptop.public], "", &as_alice);
    assert!(r.ok(), "{}", r.stderr);
    assert!(r.stdout.contains("secrets/dev.env:\n  A\n"), "{}", r.stdout);
    let as_laptop = [("KEYKO_KEY_FILE", laptop_file.as_str()), as_bob[1]];
    assert_eq!(repo.value("dev", "A", &as_laptop).stdout, "a");
    assert!(
        !repo
            .run_env(&["run", "dev", "--", "true"], "", &as_bob)
            .ok()
    );

    // Removing someone entirely; the last holder of a level cannot be removed.
    let r = repo.run_env(&["people", "remove", "bob"], "", &as_alice);
    assert!(r.ok(), "{}", r.stderr);
    assert!(!repo.read("secrets/config.toml").contains("bob"));
    assert!(
        !repo
            .run_env(&["run", "dev", "--", "true"], "", &as_laptop)
            .ok()
    );
    let r = repo.run_env(&["people", "remove", "alice"], "", &as_alice);
    assert!(
        r.stderr.contains("alice is the last person with level dev")
            && r.stderr.contains("keyko people add NAME --levels dev"),
        "{}",
        r.stderr
    );
    assert!(repo.run(&["check"]).ok());
    assert!(repo.requests().is_empty());
}

/// git with a fixed identity and no user or system config.
const GIT_ENV: [(&str, &str); 6] = [
    ("GIT_AUTHOR_NAME", "test"),
    ("GIT_AUTHOR_EMAIL", "test@example.com"),
    ("GIT_COMMITTER_NAME", "test"),
    ("GIT_COMMITTER_EMAIL", "test@example.com"),
    ("GIT_CONFIG_GLOBAL", "/dev/null"),
    ("GIT_CONFIG_NOSYSTEM", "1"),
];

fn git_out(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .envs(GIT_ENV)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into()
}

#[test]
fn invites_someone_who_joins_with_one_command() {
    if !has_sops() {
        return;
    }
    let repo = Repo::new();
    let alice = key();
    std::fs::write(repo.path("secrets/config.toml"), people_config(&alice)).unwrap();
    let alice_file = key_file(&repo, "alice", &alice);
    let mut as_alice = vec![
        ("KEYKO_KEY_FILE", alice_file.as_str()),
        ("KEYKO_SERVER", "off"),
    ];
    as_alice.extend(GIT_ENV);
    repo.set_as("dev", "A", "a", &as_alice);
    repo.set_as("production/api", "P", "p", &as_alice);
    // A shared remote, as on GitHub.
    let remote = repo._tmp.path().join("remote.git");
    git_out(
        repo._tmp.path(),
        &[
            "init",
            "-q",
            "--bare",
            "-b",
            "main",
            remote.to_str().unwrap(),
        ],
    );
    git_out(
        &repo.root,
        &["remote", "add", "origin", remote.to_str().unwrap()],
    );
    git_out(&repo.root, &["add", "secrets"]);
    git_out(&repo.root, &["commit", "-q", "-m", "secrets"]);
    git_out(&repo.root, &["push", "-q", "-u", "origin", "main"]);

    // Bob clones before he is invited, so join has to pull.
    let clone = repo._tmp.path().join("bob-clone");
    git_out(
        repo._tmp.path(),
        &[
            "clone",
            "-q",
            remote.to_str().unwrap(),
            clone.to_str().unwrap(),
        ],
    );
    let bob_file = repo._tmp.path().join("bob/key.txt");
    let mut as_bob = vec![
        ("KEYKO_KEY_FILE", bob_file.to_str().unwrap()),
        ("KEYKO_SERVER", "off"),
    ];
    as_bob.extend(GIT_ENV);

    // Only dev without --any-level; never for agents.
    let r = repo.run_env(
        &["people", "invite", "bob", "--levels", "production"],
        "",
        &as_alice,
    );
    assert!(!r.ok() && r.stderr.contains("--any-level"), "{}", r.stderr);
    let mut agent = as_alice.clone();
    agent.push(("CLAUDECODE", "1"));
    assert!(!repo.run_env(&["people", "invite", "bob"], "", &agent).ok());

    // Alice invites Bob: committed, pushed, and a code on stdout.
    let r = repo.run_env(&["people", "invite", "bob"], "", &as_alice);
    assert!(r.ok(), "{}", r.stderr);
    assert!(
        r.stderr.contains("committed and pushed secrets/"),
        "{}",
        r.stderr
    );
    let code = r
        .stdout
        .split_whitespace()
        .find(|w| w.starts_with("KEYKO-INVITE-"))
        .expect("an invite code")
        .to_string();
    let config = repo.read("secrets/config.toml");
    assert!(config.contains("invited = \""), "{config}");
    assert!(git_out(&repo.root, &["status", "--porcelain", "--", "secrets"]).is_empty());
    assert_eq!(
        git_out(&repo.root, &["log", "-1", "--format=%s", "origin/main"]),
        "secrets: invite bob (dev)\n"
    );
    let list = repo.run_env(&["people"], "", &as_alice).stdout;
    assert!(list.contains("(invited "), "{list}");
    assert!(repo.run(&["check"]).ok());

    // A wrong code changes nothing.
    let r = repo.run_in(&clone, &["join"], "KEYKO-INVITE-NOPE", &as_bob);
    assert!(
        !r.ok() && r.stderr.contains("not an invite code"),
        "{}",
        r.stderr
    );

    // Bob's one command: pulls, takes his place with his own key, pushes.
    let r = repo.run_in(&clone, &["join"], &code, &as_bob);
    assert!(r.ok(), "{}", r.stderr);
    assert!(
        r.stdout.contains("You are bob in demo, with levels dev"),
        "{}",
        r.stdout
    );
    assert!(
        r.stderr.contains("committed and pushed secrets/"),
        "{}",
        r.stderr
    );
    let invite_secret = code.strip_prefix("KEYKO-INVITE-").unwrap();
    assert!(!r.all().contains(invite_secret));
    let bob_public = std::fs::read_to_string(&bob_file)
        .unwrap()
        .lines()
        .find_map(keyko_core::public_key_of)
        .unwrap();
    let joined = std::fs::read_to_string(clone.join("secrets/config.toml")).unwrap();
    assert!(
        joined.contains(&format!(
            "bob = {{ key = \"{bob_public}\", levels = [\"dev\"] }}"
        )),
        "{joined}"
    );
    let r = repo.run_in(
        &clone,
        &["run", "dev", "--", "sh", "-c", "printf %s \"$A\""],
        "",
        &as_bob,
    );
    assert_eq!(r.stdout, "a", "{}", r.stderr);
    assert!(
        !repo
            .run_in(
                &clone,
                &["run", "production/api", "--", "true"],
                "",
                &as_bob
            )
            .ok()
    );

    // Alice pulls: the code no longer opens anything, and cannot be used again.
    git_out(&repo.root, &["pull", "-q", "--ff-only"]);
    assert!(repo.run(&["check"]).ok());
    let invite_key = format!("AGE-SECRET-KEY-{invite_secret}");
    let r = repo.run_env(
        &["run", "dev", "--", "true"],
        "",
        &[("SOPS_AGE_KEY", invite_key.as_str())],
    );
    assert!(!r.ok());
    let other = repo._tmp.path().join("other/key.txt");
    let mut as_other = vec![
        ("KEYKO_KEY_FILE", other.to_str().unwrap()),
        ("KEYKO_SERVER", "off"),
    ];
    as_other.extend(GIT_ENV);
    let r = repo.run_env(&["join"], &code, &as_other);
    assert!(
        !r.ok() && r.stderr.contains("not a pending invite"),
        "{}",
        r.stderr
    );

    // An invite nobody used: check warns, and remove cancels it.
    let r = repo.run_env(&["people", "invite", "carol", "--no-push"], "", &as_alice);
    assert!(r.ok(), "{}", r.stderr);
    assert!(r.stderr.contains("push it when ready"), "{}", r.stderr);
    let today = repo.read("secrets/config.toml");
    let day = today.split("invited = \"").nth(1).unwrap()[..10].to_string();
    std::fs::write(
        repo.path("secrets/config.toml"),
        today.replace(&day, "2020-01-01"),
    )
    .unwrap();
    let r = repo.run(&["check"]);
    assert!(
        r.ok() && r.stderr.contains("carol was invited more than 7 days ago"),
        "{}",
        r.stderr
    );
    let r = repo.run_env(&["people", "remove", "carol"], "", &as_alice);
    assert!(r.ok(), "{}", r.stderr);
    assert!(!repo.read("secrets/config.toml").contains("carol"));
}

#[test]
fn join_adopts_a_command_that_prints_your_key() {
    if !has_sops() {
        return;
    }
    let repo = Repo::new();
    let alice = key();
    std::fs::write(repo.path("secrets/config.toml"), people_config(&alice)).unwrap();
    let alice_file = key_file(&repo, "alice", &alice);
    let mut as_alice = vec![
        ("KEYKO_KEY_FILE", alice_file.as_str()),
        ("KEYKO_SERVER", "off"),
    ];
    as_alice.extend(GIT_ENV);
    repo.set_as("dev", "A", "a", &as_alice);
    let user_config = repo.root.join(".xdg-config/keyko/config.toml");
    // A new machine: no key file, and key_cmd not configured yet.
    let mut fresh = vec![("KEYKO_KEY_FILE", ""), ("KEYKO_SERVER", "off")];
    fresh.extend(GIT_ENV);
    let cat_alice = format!("cat {alice_file}");

    let mut agent = fresh.clone();
    agent.push(("CLAUDECODE", "1"));
    let r = repo.run_env(&["join", "--key-cmd", &cat_alice], "", &agent);
    assert!(
        !r.ok() && r.stderr.contains("agents cannot"),
        "{}",
        r.stderr
    );
    let other_file = key_file(&repo, "other", &key());
    let mut with_file = fresh.clone();
    with_file[0] = ("KEYKO_KEY_FILE", other_file.as_str());
    let r = repo.run_env(&["join", "--key-cmd", &cat_alice], "", &with_file);
    assert!(
        !r.ok() && r.stderr.contains("KEYKO_KEY_FILE is set"),
        "{}",
        r.stderr
    );
    let r = repo.run_env(
        &["join", "--key-cmd", &format!("cat {other_file}")],
        "",
        &fresh,
    );
    assert!(
        !r.ok() && r.stderr.contains("not in [people]"),
        "{}",
        r.stderr
    );
    let r = repo.run_env(&["join", "--key-cmd", "exit 3"], "", &fresh);
    assert!(
        !r.ok() && r.stderr.contains("key_cmd failed"),
        "{}",
        r.stderr
    );
    let r = repo.run_env(&["join", "bob", "--key-cmd", &cat_alice], "", &fresh);
    assert!(!r.ok() && r.stderr.contains("not bob's"), "{}", r.stderr);
    assert!(!user_config.exists());

    // The command prints alice's key: saved as key_cmd (0600), and it opens her files.
    let r = repo.run_env(&["join", "--key-cmd", &cat_alice], "", &fresh);
    assert!(r.ok(), "{}", r.stderr);
    assert!(r.stdout.contains("You are alice"), "{}", r.stdout);
    let saved = std::fs::read_to_string(&user_config).unwrap();
    assert!(
        saved.contains(&format!("key_cmd = \"{cat_alice}\"")),
        "{saved}"
    );
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&user_config)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let r = repo.run_env(
        &["run", "dev", "--", "sh", "-c", "test \"$A\" = a"],
        "",
        &fresh,
    );
    assert!(r.ok(), "{}", r.stderr);
    let r = repo.run_env(&["join"], "", &fresh);
    assert!(r.stdout.contains("You are alice"), "{}", r.stdout);
}

#[test]
fn recovery_files_follow_people_changes() {
    if !has_sops() {
        return;
    }
    let repo = Repo::new();
    let alice = key();
    std::fs::write(repo.path("secrets/config.toml"), people_config(&alice)).unwrap();
    let alice_file = key_file(&repo, "alice", &alice);
    let mut as_alice = vec![
        ("KEYKO_KEY_FILE", alice_file.as_str()),
        ("KEYKO_SERVER", "off"),
    ];
    as_alice.extend(GIT_ENV);
    repo.set_as("dev", "A", "a", &as_alice);
    git_out(&repo.root, &["add", "secrets"]);
    git_out(&repo.root, &["commit", "-q", "-m", "secrets"]);

    let bob = key();
    let bob_file = key_file(&repo, "bob", &bob);
    let mut as_bob = vec![
        ("KEYKO_KEY_FILE", bob_file.as_str()),
        ("KEYKO_SERVER", "off"),
    ];
    as_bob.extend(GIT_ENV);
    let commit = |message: &str| {
        git_out(&repo.root, &["add", "-A", "secrets"]);
        git_out(&repo.root, &["commit", "-q", "-m", message]);
    };
    let r = repo.run_env(&["people", "add", "bob", &bob.public], "", &as_alice);
    assert!(r.ok(), "{}", r.stderr);
    commit("add bob");
    let file = "secrets/recovery/bob.age";

    // Replacing bob's key drops his recovery file, which held the old key.
    let r = repo.run_env(&["recovery", "setup"], "", &as_bob);
    assert!(r.ok(), "{}", r.stderr);
    assert!(repo.path(file).exists());
    let bob2 = key();
    let r = repo.run_env(&["people", "add", "bob", &bob2.public], "", &as_alice);
    assert!(r.ok(), "{}", r.stderr);
    assert!(
        r.stderr.contains("removed secrets/recovery/bob.age"),
        "{}",
        r.stderr
    );
    assert!(!repo.path(file).exists());
    commit("replace bob's key");

    // Removing bob drops it too; giving or taking a level does not.
    let bob2_file = key_file(&repo, "bob2", &bob2);
    let mut as_bob2 = vec![
        ("KEYKO_KEY_FILE", bob2_file.as_str()),
        ("KEYKO_SERVER", "off"),
    ];
    as_bob2.extend(GIT_ENV);
    let r = repo.run_env(&["recovery", "setup"], "", &as_bob2);
    assert!(r.ok(), "{}", r.stderr);
    let r = repo.run_env(
        &["people", "add", "bob", "--levels", "production"],
        "",
        &as_alice,
    );
    assert!(r.ok(), "{}", r.stderr);
    let r = repo.run_env(
        &["people", "remove", "bob", "--levels", "production"],
        "",
        &as_alice,
    );
    assert!(r.ok(), "{}", r.stderr);
    assert!(repo.path(file).exists());
    let r = repo.run_env(&["people", "remove", "bob"], "", &as_alice);
    assert!(r.ok(), "{}", r.stderr);
    assert!(!repo.path(file).exists());
    commit("remove bob");

    // check warns about a file of someone not in [people]; recovery remove takes it away.
    std::fs::create_dir_all(repo.path("secrets/recovery")).unwrap();
    std::fs::write(repo.path("secrets/recovery/ghost.age"), "x").unwrap();
    let r = repo.run_env(&["check"], "", &as_alice);
    assert!(r.ok(), "{}", r.stderr);
    assert!(
        r.all()
            .contains("secrets/recovery/ghost.age belongs to nobody in [people]"),
        "{}",
        r.all()
    );
    commit("ghost");
    let r = repo.run_env(&["recovery", "remove", "ghost"], "", &as_alice);
    assert!(r.ok(), "{}", r.stderr);
    assert!(!repo.path("secrets/recovery/ghost.age").exists());
}

/// The one JSON object a `--json` run prints on stdout.
fn json_of(r: &Run) -> Value {
    serde_json::from_str(&r.stdout).unwrap_or_else(|e| panic!("{e}: {}\n{}", r.stdout, r.stderr))
}

#[test]
fn json_output_and_error_codes_for_agents() {
    if !has_sops() {
        return;
    }
    let repo = Repo::new();
    let alice = key();
    std::fs::write(repo.path("secrets/config.toml"), people_config(&alice)).unwrap();
    let alice_file = key_file(&repo, "alice", &alice);
    let mut as_alice = vec![
        ("KEYKO_KEY_FILE", alice_file.as_str()),
        ("KEYKO_SERVER", "off"),
    ];
    as_alice.extend(GIT_ENV);
    repo.set_as("dev", "A", "a", &as_alice);
    repo.set_as("production/api", "P", "p", &as_alice);

    // Success: {"version":1,"ok":true,"data":...}, with --json before or after the command.
    let r = repo.run_env(&["--json", "whoami"], "", &as_alice);
    assert!(r.ok(), "{}", r.stderr);
    let v = json_of(&r);
    assert_eq!(
        (v["version"].clone(), v["ok"].clone()),
        (json!(1), json!(true))
    );
    assert_eq!(v["data"]["person"], "alice");
    assert_eq!(v["data"]["levels"], json!(["dev", "preview", "production"]));
    assert_eq!(v["data"]["public_key"], alice.public.as_str());
    assert_eq!(v["data"]["agent"], false);
    let v = json_of(&repo.run_env(&["people", "--json"], "", &as_alice));
    assert_eq!(v["data"]["people"][0]["name"], "alice");
    assert_eq!(v["data"]["people"][0]["you"], true);
    let v = json_of(&repo.run_env(&["recovery", "--json"], "", &as_alice));
    assert_eq!(v["data"]["files"], json!([]));
    assert_eq!(v["data"]["you"], "alice");
    let r = repo.run_env(&["check", "--json"], "", &as_alice);
    assert!(r.ok(), "{}", r.stderr);
    assert!(json_of(&r)["data"]["findings"].is_array());

    // check still reports its findings when it fails.
    std::fs::write(repo.path("secrets/notes.txt"), "x").unwrap();
    let r = repo.run_env(&["check", "--json"], "", &as_alice);
    assert_eq!(r.status, 1);
    let v = json_of(&r);
    assert_eq!(v["ok"], false);
    assert_eq!(v["error"]["code"], "CHECK_FAILED");
    assert_eq!(v["data"]["findings"][0]["severity"], "error");
    std::fs::remove_file(repo.path("secrets/notes.txt")).unwrap();

    // Errors of run carry a stable code and the command that fixes them.
    let mut agent = as_alice.clone();
    agent.push(("CLAUDECODE", "1"));
    let r = repo.run_env(
        &["--json", "run", "production/api", "--", "true"],
        "",
        &agent,
    );
    assert_eq!(r.status, 1);
    let v = json_of(&r);
    assert_eq!(v["error"]["code"], "AGENT_REFUSED");
    assert_eq!(v["error"]["action"], "keyko run production/api -- true");
    let mut nobody = vec![("KEYKO_SERVER", "off")];
    nobody.extend(GIT_ENV);
    let v = json_of(&repo.run_env(&["--json", "run", "dev", "--", "true"], "", &nobody));
    assert_eq!(v["error"]["code"], "NO_PERSONAL_KEY");
    assert_eq!(v["error"]["action"], "keyko join");
    let v = json_of(&repo.run_env(&["--json", "run", "nope", "--", "true"], "", &as_alice));
    assert_eq!(v["error"]["code"], "TARGET_NOT_FOUND");
    let bob = key_file(&repo, "bob", &key());
    let mut as_bob = vec![("KEYKO_KEY_FILE", bob.as_str()), ("KEYKO_SERVER", "off")];
    as_bob.extend(GIT_ENV);
    let v = json_of(&repo.run_env(&["--json", "run", "dev", "--", "true"], "", &as_bob));
    assert_eq!(v["error"]["code"], "NOT_IN_PEOPLE");
    assert!(
        v["error"]["action"]
            .as_str()
            .unwrap()
            .starts_with("keyko people add ")
    );

    // A command --json does not cover, bad arguments, and no project.
    let v = json_of(&repo.run_env(&["--json", "names", "dev"], "", &as_alice));
    assert_eq!(v["error"]["code"], "JSON_UNSUPPORTED");
    let r = repo.run_env(&["--json", "nonsense"], "", &as_alice);
    assert_eq!(r.status, 2);
    assert_eq!(json_of(&r)["error"]["code"], "USAGE");
    std::fs::rename(repo.path("secrets/config.toml"), repo.path("config.bak")).unwrap();
    let v = json_of(&repo.run_env(&["--json", "whoami"], "", &as_alice));
    assert_eq!(v["error"]["code"], "NO_PROJECT");
    assert_eq!(v["error"]["action"], "keyko init");
    std::fs::rename(repo.path("config.bak"), repo.path("secrets/config.toml")).unwrap();

    // Without --json, people still get text on stderr.
    let r = repo.run_env(&["run", "dev", "--", "true"], "", &nobody);
    assert!(
        r.stdout.is_empty() && r.stderr.starts_with("keyko: "),
        "{}",
        r.all()
    );
}

/// The `doctor --json` items of a section, as `(status, message, action)`.
fn doctor_items(v: &Value, section: &str) -> Vec<(String, String, Option<String>)> {
    v["data"]["sections"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == section)
        .unwrap_or_else(|| panic!("no section {section} in {v}"))["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| {
            (
                i["status"].as_str().unwrap().to_string(),
                i["message"].as_str().unwrap().to_string(),
                i["action"].as_str().map(str::to_string),
            )
        })
        .collect()
}

#[test]
fn doctor_explains_what_keyko_sees_without_touching_keys() {
    if !has_sops() {
        return;
    }
    let repo = Repo::new();
    let alice = key();
    std::fs::write(repo.path("secrets/config.toml"), people_config(&alice)).unwrap();
    let alice_file = key_file(&repo, "alice", &alice);
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&alice_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let mut as_alice = vec![
        ("KEYKO_KEY_FILE", alice_file.as_str()),
        ("KEYKO_SERVER", "off"),
    ];
    as_alice.extend(GIT_ENV);
    repo.set_as("dev", "A", "a", &as_alice);
    let bob = key();
    let r = repo.run_env(&["people", "add", "bob", &bob.public], "", &as_alice);
    assert!(r.ok(), "{}", r.stderr);

    // Alice: her key, her levels, no problems.
    let r = repo.run_env(&["doctor"], "", &as_alice);
    assert!(r.ok(), "{}", r.stderr);
    assert!(
        r.stdout.contains("you are alice in [people]"),
        "{}",
        r.stdout
    );
    assert!(r.stdout.contains("Nothing to fix."), "{}", r.stdout);
    let v = json_of(&repo.run_env(&["doctor", "--json"], "", &as_alice));
    assert_eq!(v["data"]["summary"]["errors"], 0);
    assert!(doctor_items(&v, "Access").contains(&(
        "ok".into(),
        "production: your key".into(),
        None
    )));
    let recovery = doctor_items(&v, "Recovery");
    assert_eq!(recovery[0].2.as_deref(), Some("keyko recovery setup"));

    // Bob under an agent: the level he lacks comes with the command that gives it.
    let bob_file = key_file(&repo, "bob", &bob);
    let mut as_bob = vec![
        ("KEYKO_KEY_FILE", bob_file.as_str()),
        ("KEYKO_SERVER", "off"),
        ("CLAUDECODE", "1"),
    ];
    as_bob.extend(GIT_ENV);
    let v = json_of(&repo.run_env(&["doctor", "--json"], "", &as_bob));
    let access = doctor_items(&v, "Access");
    assert!(
        access.contains(&(
            "info".into(),
            "production: not given to bob".into(),
            Some("keyko people add bob --levels production".into())
        )),
        "{access:?}"
    );
    assert!(doctor_items(&v, "Agent mode")[0].1.contains("CLAUDECODE"));

    // No key: points to join. A problem check finds shows up with its count.
    std::fs::write(repo.path("secrets/notes.txt"), "x").unwrap();
    let mut nobody = vec![
        ("KEYKO_KEY_FILE", "/nonexistent/key.txt"),
        ("KEYKO_SERVER", "off"),
    ];
    nobody.extend(GIT_ENV);
    let v = json_of(&repo.run_env(&["doctor", "--json"], "", &nobody));
    assert_eq!(
        doctor_items(&v, "Your key")[0].2.as_deref(),
        Some("keyko join")
    );
    assert_eq!(v["data"]["summary"]["errors"], 1);
    std::fs::remove_file(repo.path("secrets/notes.txt")).unwrap();

    // Read-only: key_cmd never runs, and a locked key without .pub is not unlocked.
    let marker = repo._tmp.path().join("key_cmd-ran");
    let cmd = format!("touch {} && cat {alice_file}", marker.display());
    let mut with_cmd = vec![
        ("KEYKO_KEY_FILE", ""),
        ("KEYKO_KEY_CMD", cmd.as_str()),
        ("KEYKO_SERVER", "off"),
    ];
    with_cmd.extend(GIT_ENV);
    let v = json_of(&repo.run_env(&["doctor", "--json"], "", &with_cmd));
    assert!(!marker.exists());
    assert_eq!(
        doctor_items(&v, "Your key")[0].2.as_deref(),
        Some("keyko whoami")
    );
    let locked = repo._tmp.path().join("locked.txt");
    std::fs::write(
        &locked,
        keyko_core::encrypt_passphrase(&format!("{}\n", alice.private), "pw").unwrap(),
    )
    .unwrap();
    let mut as_locked = vec![
        ("KEYKO_KEY_FILE", locked.to_str().unwrap()),
        ("KEYKO_SERVER", "off"),
    ];
    as_locked.extend(GIT_ENV);
    let r = repo.run_env(&["doctor", "--json"], "", &as_locked);
    assert!(r.ok(), "{}", r.stderr);
    let items = doctor_items(&json_of(&r), "Your key");
    assert!(
        items.iter().any(|i| i.1.contains("passphrase-locked")),
        "{items:?}"
    );

    // Outside a project it still reports the tools and your key.
    std::fs::rename(repo.path("secrets/config.toml"), repo.path("config.bak")).unwrap();
    let v = json_of(&repo.run_env(&["doctor", "--json"], "", &as_alice));
    assert_eq!(
        doctor_items(&v, "Project")[0].2.as_deref(),
        Some("keyko init")
    );
    assert!(doctor_items(&v, "Your key")[0].0 == "ok");
    std::fs::rename(repo.path("config.bak"), repo.path("secrets/config.toml")).unwrap();
}

/// An agent connected to `keyko mcp`, that answers its questions.
struct Agent {
    child: std::process::Child,
    stdin: Option<std::process::ChildStdin>,
    lines: std::io::Lines<std::io::BufReader<std::process::ChildStdout>>,
    next: u64,
    /// The questions keyko asked since the last look.
    questions: Vec<String>,
    /// What happens while the next question waits for its answer.
    meanwhile: Option<Box<dyn FnOnce()>>,
}

const QUESTIONS: &str = r#"{"elicitation":{"form":{},"url":{}}}"#;

impl Agent {
    fn connect(repo: &Repo, name: &str, capabilities: &str, env: &[(&str, &str)]) -> Agent {
        use std::io::BufRead;
        let mut child = repo
            .command(&["mcp"], env)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut agent = Agent {
            stdin: child.stdin.take(),
            lines: std::io::BufReader::new(child.stdout.take().unwrap()).lines(),
            child,
            next: 0,
            questions: Vec::new(),
            meanwhile: None,
        };
        let capabilities: Value = serde_json::from_str(capabilities).unwrap();
        let hello = agent.request(
            "initialize",
            json!({
                "protocolVersion": "2025-06-18",
                "capabilities": capabilities,
                "clientInfo": { "name": name, "version": "1" },
            }),
            &Value::Null,
        );
        assert_eq!(hello["result"]["protocolVersion"], "2025-06-18");
        agent.send(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }));
        agent
    }

    fn send(&mut self, message: &Value) {
        writeln!(self.stdin.as_mut().unwrap(), "{message}").unwrap();
    }

    fn receive(&mut self) -> Value {
        serde_json::from_str(&self.lines.next().expect("keyko answers").unwrap()).unwrap()
    }

    /// Sends a request, and `answer` to each question until its response comes.
    fn request(&mut self, method: &str, params: Value, answer: &Value) -> Value {
        self.next += 1;
        let id = self.next;
        self.send(&json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }));
        loop {
            let message = self.receive();
            if message["method"] == "elicitation/create" {
                let question = message["params"]["message"].as_str().unwrap();
                self.questions.push(question.to_string());
                if let Some(happens) = self.meanwhile.take() {
                    happens();
                }
                // Longer than an agent that answers without showing it.
                if answer["unseen"] != true {
                    std::thread::sleep(std::time::Duration::from_millis(250));
                }
                self.send(&json!({
                    "jsonrpc": "2.0", "id": message["id"], "result": answer["result"],
                }));
                continue;
            }
            assert_eq!(message["id"], id, "{message}");
            return message;
        }
    }

    /// Calls a tool: whether it worked, and what it returned.
    fn call(&mut self, tool: &str, args: Value, answer: &Value) -> (bool, Value) {
        let r = self.request(
            "tools/call",
            json!({ "name": tool, "arguments": args }),
            answer,
        );
        let text = r["result"]["content"][0]["text"].as_str().unwrap();
        (
            r["result"]["isError"] == false,
            serde_json::from_str(text).unwrap(),
        )
    }

    fn asked(&mut self) -> Vec<String> {
        std::mem::take(&mut self.questions)
    }

    fn tools(&mut self) -> Vec<String> {
        self.request("tools/list", json!({}), &Value::Null)["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_string())
            .collect()
    }
}

impl Drop for Agent {
    fn drop(&mut self) {
        self.stdin.take();
        let _ = self.child.wait();
    }
}

fn accept() -> Value {
    json!({ "result": { "action": "accept", "content": {} } })
}

fn decline() -> Value {
    json!({ "result": { "action": "decline" } })
}

fn show_a(target: &str) -> Value {
    json!({ "target": target, "command": ["sh", "-c", "echo \"$A\"; test -n \"$A\""] })
}

#[test]
fn agents_ask_the_user_through_mcp() {
    if !has_sops() {
        return;
    }
    let repo = Repo::new();
    let alice = key();
    let config = people_config(&alice);
    std::fs::write(repo.path("secrets/config.toml"), &config).unwrap();
    let alice_file = key_file(&repo, "alice", &alice);
    let me = [
        ("KEYKO_KEY_FILE", alice_file.as_str()),
        ("KEYKO_SERVER", "off"),
    ];
    repo.set_as("dev", "A", "dev-value", &me);
    repo.set_as("production/api", "A", "prod-value", &me);
    repo.set_as("production/web", "A", "web-value", &me);
    let mut agent = Agent::connect(&repo, "claude-code", QUESTIONS, &me);
    assert_eq!(
        agent.tools(),
        [
            "status",
            "names",
            "run",
            "scan_env_files",
            "check_import",
            "import",
            "set_random",
            "unset",
            "sync"
        ]
    );

    // Levels open to agents, and names, ask nothing. Values do not come back.
    let (ok, v) = agent.call("run", show_a("dev"), &decline());
    assert!(ok && v["exit_code"] == 0 && v["stdout"] == "[A]\n", "{v}");
    let (ok, v) = agent.call("names", json!({ "target": "production/api" }), &decline());
    assert!(ok && v["names"] == json!(["A"]), "{v}");
    // The environment does not say it is an agent, but what it runs knows.
    let nested = json!({ "target": "dev", "command": [
        env!("CARGO_BIN_EXE_keyko"), "run", "production/api", "--", "true",
    ]});
    let (_, v) = agent.call("run", nested, &decline());
    assert!(
        v["stderr"]
            .as_str()
            .unwrap()
            .contains("agents can only open"),
        "{v}"
    );
    assert!(agent.asked().is_empty());

    // A no is a no, and the next request asks again.
    let (ok, v) = agent.call("run", show_a("production/api"), &decline());
    assert!(
        !ok && v["code"] == "APPROVAL_DENIED" && v["action"].is_null(),
        "{v}"
    );
    assert_eq!(
        agent.asked(),
        [
            "Let the agent use production secrets of demo in any command until it closes?\n\
          Runs: sh -c 'echo \"$A\"; test -n \"$A\"'\n\
          File: secrets/production/api.env"
        ]
    );
    // An agent that turns it down unseen gets the command for the user instead.
    let unseen = json!({ "unseen": true, "result": { "action": "cancel" } });
    let (_, v) = agent.call("run", show_a("production/api"), &unseen);
    assert_eq!(v["code"], "AGENT_REFUSED", "{v}");
    let action = v["action"].as_str().unwrap();
    assert!(
        action.starts_with("keyko run production/api -- sh -c"),
        "{v}"
    );
    assert_eq!(agent.asked().len(), 1);

    // Only this command, and then for the session: one yes covers the level.
    let once = json!({ "result": { "action": "accept", "content": { "only_once": true } } });
    let (ok, v) = agent.call("run", show_a("production/api"), &once);
    assert!(ok && v["stdout"] == "[A]\n", "{v}");
    let (ok, v) = agent.call("run", show_a("production/api"), &accept());
    assert!(ok, "{v}");
    assert_eq!(agent.asked().len(), 2);
    let (ok, v) = agent.call("run", show_a("production/web"), &decline());
    assert!(ok, "{v}");
    let set = json!({ "target": "production/api", "name": "B" });
    let (ok, v) = agent.call("set_random", set.clone(), &decline());
    assert!(ok && v["set"] == "B", "{v}");
    let b = repo.value("production/api", "B", &me).stdout;
    assert_eq!(b.trim().len(), 64, "{b}");
    assert!(agent.call("unset", set, &decline()).0);
    let (_, v) = agent.call("status", json!({}), &decline());
    assert_eq!(v["allowed_by_the_user"], json!(["production"]), "{v}");
    assert!(agent.asked().is_empty());

    // Another agent starts from nothing. Nothing is asked in vain.
    let mut other = Agent::connect(&repo, "codex-mcp-client", QUESTIONS, &me);
    let (_, v) = other.call("status", json!({}), &decline());
    assert_eq!(v["allowed_by_the_user"], json!([]), "{v}");
    let (_, v) = other.call("run", show_a("production/none"), &accept());
    assert_eq!(v["code"], "TARGET_NOT_FOUND", "{v}");
    let bad = json!({ "target": "production/api", "name": "not valid" });
    let (ok, _) = other.call("set_random", bad, &accept());
    assert!(!ok);
    let bob = key();
    let no_level = config.replace(r#", "production"] }"#, r#"] }"#).replacen(
        "\n[[files]]",
        &format!(
            "bob = {{ key = \"{}\", levels = [\"production\"] }}\n\n[[files]]",
            bob.public
        ),
        1,
    );
    std::fs::write(repo.path("secrets/config.toml"), no_level).unwrap();
    let (_, v) = other.call("run", show_a("production/api"), &accept());
    assert_eq!(v["code"], "LEVEL_DENIED", "{v}");
    std::fs::write(repo.path("secrets/config.toml"), &config).unwrap();
    assert!(other.asked().is_empty());

    // An agent that cannot ask says what the user can run.
    let mut plain = Agent::connect(&repo, "plain", "{}", &me);
    let (_, v) = plain.call("run", show_a("production/api"), &accept());
    assert_eq!(v["code"], "AGENT_REFUSED", "{v}");
    assert!(plain.asked().is_empty());

    // Without MCP nothing changes: agents are refused.
    let mut env = me.to_vec();
    env.push(("CLAUDECODE", "1"));
    let r = repo.value("production/api", "A", &env);
    assert!(
        r.stderr.contains("agents can only open dev-level files"),
        "{}",
        r.stderr
    );
}

#[test]
fn antigravity_asks_with_a_tool_per_level() {
    if !has_sops() {
        return;
    }
    let repo = Repo::new();
    let alice = key();
    std::fs::write(repo.path("secrets/config.toml"), people_config(&alice)).unwrap();
    let alice_file = key_file(&repo, "alice", &alice);
    let me = [
        ("KEYKO_KEY_FILE", alice_file.as_str()),
        ("KEYKO_SERVER", "off"),
    ];
    repo.set_as("production/api", "A", "prod-value", &me);
    let mut agent = Agent::connect(&repo, "antigravity-client", QUESTIONS, &me);
    let tools = agent.tools();
    assert!(tools.contains(&"allow_production".into()), "{tools:?}");
    assert!(
        !tools
            .iter()
            .any(|t| t == "allow_dev" || t.ends_with("_sync")),
        "{tools:?}"
    );
    let (_, v) = agent.call("run", show_a("production/api"), &accept());
    assert_eq!(v["code"], "APPROVAL_REQUIRED", "{v}");
    assert!(
        v["message"]
            .as_str()
            .unwrap()
            .contains("call allow_production,"),
        "{v}"
    );
    let (ok, v) = agent.call("allow_production", json!({}), &accept());
    assert!(ok, "{v}");
    let (ok, v) = agent.call("run", show_a("production/api"), &accept());
    assert!(ok && v["exit_code"] == 0, "{v}");
    assert!(agent.asked().is_empty());

    // Other agents, which would not ask about it, do not have that tool.
    let mut other = Agent::connect(&repo, "claude-code", QUESTIONS, &me);
    let (ok, _) = other.call("allow_production", json!({}), &accept());
    assert!(!ok);
    let (_, v) = other.call("run", show_a("production/api"), &decline());
    assert_eq!(v["code"], "APPROVAL_DENIED", "{v}");
}

#[test]
fn allowed_files_open_with_the_users_own_key() {
    if !has_sops() {
        return;
    }
    let repo = Repo::new();
    let (alice, bot) = (key(), key());
    let config = people_config(&alice).replacen(
        "\n[[files]]",
        &format!(
            "bot = {{ key = \"{}\", levels = [\"dev\"] }}\n\n[[files]]",
            bot.public
        ),
        1,
    );
    std::fs::write(repo.path("secrets/config.toml"), config).unwrap();
    let alice_file = key_file(&repo, "alice", &alice);
    let bot_file = key_file(&repo, "bot", &bot);
    let me = [
        ("KEYKO_KEY_FILE", alice_file.as_str()),
        ("KEYKO_SERVER", "off"),
    ];
    repo.set_as("production/api", "A", "prod-value", &me);

    // The user's key comes from a command, and the agent has its own.
    let marker = repo._tmp.path().join("key_cmd-ran");
    let dir = repo.path(".xdg-config/keyko");
    std::fs::create_dir_all(&dir).unwrap();
    let user_config = dir.join("config.toml");
    let text = format!(
        "key_cmd = \"touch {} && cat {alice_file}\"\nagent_key_file = \"{bot_file}\"\n",
        marker.display()
    );
    std::fs::write(&user_config, text).unwrap();
    let env = [("KEYKO_KEY_FILE", ""), ("KEYKO_SERVER", "off")];
    let mut agent = Agent::connect(&repo, "claude-code", QUESTIONS, &env);
    // The command, which may show its own prompt, waits for the answer.
    let (ok, v) = agent.call("run", show_a("production/api"), &decline());
    assert!(!ok && !marker.exists(), "{v}");
    let (ok, v) = agent.call("run", show_a("production/api"), &accept());
    assert!(ok && marker.exists() && v["exit_code"] == 0, "{v}");

    // A locked key would not open after a yes, so it does not ask.
    let locked = repo._tmp.path().join("locked.txt");
    let text = keyko_core::encrypt_passphrase(&format!("{}\n", alice.private), "pw").unwrap();
    std::fs::write(&locked, text).unwrap();
    std::fs::write(repo._tmp.path().join("locked.txt.pub"), &alice.public).unwrap();
    let env = [
        ("KEYKO_KEY_FILE", locked.to_str().unwrap()),
        ("KEYKO_SERVER", "off"),
    ];
    let mut agent = Agent::connect(&repo, "claude-code", QUESTIONS, &env);
    let (_, v) = agent.call("run", show_a("production/api"), &accept());
    assert!(
        v["message"]
            .as_str()
            .unwrap()
            .contains("passphrase-protected"),
        "{v}"
    );
    assert!(agent.asked().is_empty());
}

#[test]
fn agents_ask_before_syncing_to_dokploy() {
    if !has_sops() {
        return;
    }
    let repo = Repo::new();
    repo.write_config(DOKPLOY);
    repo.set("production/api", "TOKEN", "new-value");
    let d = dokploy("TOKEN=stale", "");
    let env = [
        ("DOKPLOY_API_KEY", "dok"),
        ("DOKPLOY_URL", d.fake.url.as_str()),
    ];
    let mut agent = Agent::connect(&repo, "claude-code", QUESTIONS, &env);
    // Permission to use the secrets does not cover publishing them.
    let run = json!({ "target": "production/api", "command": ["true"] });
    let (ok, v) = agent.call("run", run, &accept());
    assert!(ok, "{v}");
    let sync = json!({ "target": "production/api", "deploy": true });
    let (ok, v) = agent.call("sync", sync.clone(), &decline());
    assert!(!ok && posts(&d).is_empty(), "{v}");
    assert_eq!(v["code"], "APPROVAL_DENIED", "{v}");
    let (ok, v) = agent.call("sync", sync.clone(), &accept());
    assert!(ok && v["saved"] == true && v["deploying"] == true, "{v}");
    assert!(!v.to_string().contains("new-value") && v.to_string().contains("TOKEN"));
    assert_eq!(posts(&d).len(), 2);
    assert!(agent.call("sync", sync, &decline()).0);
    let asked = agent.asked();
    assert_eq!(asked.len(), 3);
    assert!(
        asked[1].starts_with("Let the agent sync production secrets of demo to Dokploy until")
            && asked[1].contains("Saves to Dokploy: and redeploys the application"),
        "{asked:?}"
    );

    // Without MCP: refused before anything else, as always.
    let mut env = env.to_vec();
    env.push(("CLAUDECODE", "1"));
    let r = repo.run_env(&["sync", "production/api", "--yes"], "", &env);
    assert!(
        r.stderr.contains("agents cannot sync secrets to Dokploy"),
        "{}",
        r.stderr
    );
}

#[test]
fn mcp_stops_commands_that_are_cancelled_or_left_behind() {
    if !has_sops() {
        return;
    }
    let repo = Repo::new();
    repo.set("dev", "A", "dev-value");
    let mut agent = Agent::connect(&repo, "claude-code", QUESTIONS, &[]);
    let started = |file: &Path| {
        let pid = |f: &Path| {
            std::fs::read_to_string(f)
                .ok()
                .filter(|t| t.ends_with('\n'))
        };
        let start = std::time::Instant::now();
        while pid(file).is_none() {
            assert!(start.elapsed().as_secs() < 20, "the command starts");
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        pid(file).unwrap().trim().to_string()
    };
    let alive = |pid: &str| {
        Command::new("kill")
            .args(["-0", pid])
            .stderr(Stdio::null())
            .status()
            .unwrap()
            .success()
    };
    let ends = |pid: &str| {
        let start = std::time::Instant::now();
        while alive(pid) {
            assert!(start.elapsed().as_secs() < 20, "the command ends");
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    };
    let slow = |file: &Path| {
        let script = format!("sleep 60 & echo $! > {}; wait", file.display());
        json!({ "name": "run", "arguments": { "target": "dev", "command": ["sh", "-c", script] } })
    };

    let first = repo._tmp.path().join("first");
    agent.send(
        &json!({ "jsonrpc": "2.0", "id": "slow", "method": "tools/call", "params": slow(&first) }),
    );
    let pid = started(&first);
    // Meanwhile it still answers.
    let (ok, _) = agent.call("names", json!({ "target": "dev" }), &Value::Null);
    assert!(ok && alive(&pid));
    agent.send(&json!({
        "jsonrpc": "2.0", "method": "notifications/cancelled", "params": { "requestId": "slow" },
    }));
    ends(&pid);

    // A cancelled question frees the next request, and gets no answer of its own.
    let ask =
        json!({ "name": "run", "arguments": { "target": "production/api", "command": ["true"] } });
    repo.set("production/api", "A", "prod-value");
    agent.send(&json!({ "jsonrpc": "2.0", "id": "ask", "method": "tools/call", "params": ask }));
    let question = agent.receive();
    assert_eq!(question["method"], "elicitation/create", "{question}");
    agent.send(&json!({
        "jsonrpc": "2.0", "method": "notifications/cancelled", "params": { "requestId": "ask" },
    }));
    let withdrawn = agent.receive();
    assert_eq!(
        withdrawn["method"], "notifications/cancelled",
        "{withdrawn}"
    );
    assert_eq!(withdrawn["params"]["requestId"], question["id"]);
    let (ok, _) = agent.call("names", json!({ "target": "dev" }), &Value::Null);
    assert!(ok);

    let second = repo._tmp.path().join("second");
    agent.send(
        &json!({ "jsonrpc": "2.0", "id": "left", "method": "tools/call", "params": slow(&second) }),
    );
    let pid = started(&second);
    drop(agent);
    ends(&pid);
}

fn recovery_code(stdout: &str) -> String {
    stdout
        .split_whitespace()
        .find(|w| w.starts_with("KEYKO-RECOVERY-"))
        .unwrap_or_else(|| panic!("no recovery code in {stdout}"))
        .to_string()
}

#[test]
fn recovery_codes_hold_your_key_and_join_restores_it() {
    if !has_sops() {
        return;
    }
    let repo = Repo::new();
    let alice = key();
    std::fs::write(repo.path("secrets/config.toml"), people_config(&alice)).unwrap();
    let alice_file = key_file(&repo, "alice", &alice);
    let mut as_alice = vec![
        ("KEYKO_KEY_FILE", alice_file.as_str()),
        ("KEYKO_SERVER", "off"),
    ];
    as_alice.extend(GIT_ENV);
    repo.set_as("dev", "A", "a", &as_alice);
    let remote = repo._tmp.path().join("remote.git");
    git_out(
        repo._tmp.path(),
        &[
            "init",
            "-q",
            "--bare",
            "-b",
            "main",
            remote.to_str().unwrap(),
        ],
    );
    git_out(
        &repo.root,
        &["remote", "add", "origin", remote.to_str().unwrap()],
    );
    git_out(&repo.root, &["add", "secrets"]);
    git_out(&repo.root, &["commit", "-q", "-m", "secrets"]);
    git_out(&repo.root, &["push", "-q", "-u", "origin", "main"]);
    let file = "secrets/recovery/alice.age";

    // Never under an agent, whatever [agents] allows.
    let mut agent = as_alice.clone();
    agent.push(("CLAUDECODE", "1"));
    let r = repo.run_env(&["recovery", "setup"], "", &agent);
    assert!(
        !r.ok() && r.stderr.contains("never pass through an agent"),
        "{}",
        r.stderr
    );
    assert!(!repo.path(file).exists());

    // Setup: a new code on stdout, the file committed and pushed, check still clean.
    let r = repo.run_env(&["recovery", "setup"], "", &as_alice);
    assert!(r.ok(), "{}", r.stderr);
    assert!(
        r.stderr.contains("committed and pushed secrets/"),
        "{}",
        r.stderr
    );
    let code = recovery_code(&r.stdout);
    assert!(
        repo.read(file)
            .starts_with("-----BEGIN AGE ENCRYPTED FILE-----")
    );
    assert!(!repo.read(file).contains(&alice.public));
    let r = repo.run_env(&["check"], "", &as_alice);
    assert!(r.ok(), "{}", r.stderr);
    let r = repo.run_env(&["recovery"], "", &as_alice);
    assert!(r.stdout.contains("alice  (you, pushed)"), "{}", r.stdout);
    let r = repo.run_env(&["recovery", "setup"], "", &as_alice);
    assert!(
        !r.ok() && r.stderr.contains("keyko recovery rotate"),
        "{}",
        r.stderr
    );

    // Verify: the code in any case opens it; another code or a typo does not.
    let r = repo.run_env(&["recovery", "verify"], &code.to_lowercase(), &as_alice);
    assert!(r.ok(), "{}", r.stderr);
    assert!(r.stderr.contains("current key"), "{}", r.stderr);
    let mut typo = code.clone();
    let last = typo.pop().unwrap();
    typo.push(if last == '0' { '1' } else { '0' });
    let r = repo.run_env(&["recovery", "verify"], &typo, &as_alice);
    assert!(!r.ok() && r.stderr.contains("typo"), "{}", r.stderr);
    let r = repo.run_env(&["recovery", "verify"], "KEYKO-INVITE-X", &as_alice);
    assert!(
        !r.ok() && r.stderr.contains("not a recovery code"),
        "{}",
        r.stderr
    );

    // Rotate: a new code; the old one no longer opens the current file.
    let r = repo.run_env(&["recovery", "rotate"], "", &as_alice);
    assert!(r.ok(), "{}", r.stderr);
    assert!(r.stderr.contains("git history"), "{}", r.stderr);
    let rotated = recovery_code(&r.stdout);
    assert_ne!(rotated, code);
    let r = repo.run_env(&["recovery", "verify"], &code, &as_alice);
    assert!(
        !r.ok() && r.stderr.contains("does not open"),
        "{}",
        r.stderr
    );
    assert!(
        repo.run_env(&["recovery", "verify"], &rotated, &as_alice)
            .ok()
    );

    // Remove, then set up again reusing a code from another project.
    let r = repo.run_env(&["recovery", "remove"], "", &as_alice);
    assert!(r.ok(), "{}", r.stderr);
    assert!(!repo.path(file).exists());
    let r = repo.run_env(&["recovery", "setup"], &code, &as_alice);
    assert!(r.ok(), "{}", r.stderr);
    assert!(!r.stdout.contains("KEYKO-RECOVERY-"), "{}", r.stdout);
    assert!(repo.run_env(&["recovery", "verify"], &code, &as_alice).ok());
    let log = git_out(&repo.root, &["log", "--format=%s", "-4"]);
    assert_eq!(
        log.lines().collect::<Vec<_>>(),
        [
            "secrets: add recovery file of alice",
            "secrets: remove recovery file of alice",
            "secrets: rotate recovery file of alice",
            "secrets: add recovery file of alice",
        ]
    );

    // A new machine: no key yet, and the error points to the recovery code.
    let new_file = repo._tmp.path().join("new-machine/keyko/key.txt");
    let mut as_new = vec![
        ("KEYKO_KEY_FILE", new_file.to_str().unwrap()),
        ("KEYKO_SERVER", "off"),
    ];
    as_new.extend(GIT_ENV);
    let r = repo.run_env(&["run", "dev", "--", "true"], "", &as_new);
    assert!(
        !r.ok() && r.stderr.contains("recovery code"),
        "{}",
        r.stderr
    );

    // join refuses under an agent, with a typo, with a code that opens nothing, with key_cmd.
    let mut agent_new = as_new.clone();
    agent_new.push(("CLAUDECODE", "1"));
    let r = repo.run_env(&["join"], &code, &agent_new);
    assert!(
        !r.ok() && r.stderr.contains("never pass through an agent"),
        "{}",
        r.stderr
    );
    let r = repo.run_env(&["join"], &typo, &as_new);
    assert!(!r.ok() && r.stderr.contains("typo"), "{}", r.stderr);
    let r = repo.run_env(&["join"], &rotated, &as_new);
    assert!(
        !r.ok() && r.stderr.contains("opens no file"),
        "{}",
        r.stderr
    );
    let r = repo.run_env(&["join", "bob"], &code, &as_new);
    assert!(
        !r.ok() && r.stderr.contains("bob has no recovery file"),
        "{}",
        r.stderr
    );
    let mut with_cmd = vec![
        ("KEYKO_KEY_FILE", ""),
        ("KEYKO_KEY_CMD", "false"),
        ("KEYKO_SERVER", "off"),
    ];
    with_cmd.extend(GIT_ENV);
    let r = repo.run_env(&["join"], &code, &with_cmd);
    assert!(!r.ok() && r.stderr.contains("key_cmd"), "{}", r.stderr);
    let other_file = key_file(&repo, "other", &key());
    let mut as_other = vec![
        ("KEYKO_KEY_FILE", other_file.as_str()),
        ("KEYKO_SERVER", "off"),
    ];
    as_other.extend(GIT_ENV);
    let r = repo.run_env(&["join"], &code, &as_other);
    assert!(!r.ok() && r.stderr.contains("move it away"), "{}", r.stderr);
    assert!(!new_file.exists());

    // The code restores the key file (0600), with nothing to commit, and it opens alice's files.
    let r = repo.run_env(&["join"], &code.to_lowercase(), &as_new);
    assert!(r.ok(), "{}", r.stderr);
    assert!(r.stdout.contains("You are alice"), "{}", r.stdout);
    assert!(
        std::fs::read_to_string(&new_file)
            .unwrap()
            .contains(&alice.private)
    );
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&new_file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    assert_eq!(
        git_out(&repo.root, &["status", "--porcelain", "--", "secrets"]),
        ""
    );
    let r = repo.run_env(
        &["run", "dev", "--", "sh", "-c", "test \"$A\" = a"],
        "",
        &as_new,
    );
    assert!(r.ok(), "{}", r.stderr);
    let r = repo.run_env(&["join"], "", &as_new);
    assert!(r.stdout.contains("You are alice"), "{}", r.stdout);

    // A file for a replaced key is stale.
    let config = repo
        .read("secrets/config.toml")
        .replace(&alice.public, &key().public);
    std::fs::write(repo.path("secrets/config.toml"), config).unwrap();
    let r = repo.run_env(&["recovery", "verify", "alice"], &code, &as_alice);
    assert!(!r.ok() && r.stderr.contains("old key"), "{}", r.stderr);
}

#[test]
fn mixes_people_with_level_keys_from_the_key_server() {
    if !has_sops() {
        return;
    }
    let repo = Repo::new();
    let dana = key();
    let dana_file = key_file(&repo, "dana", &dana);
    // A 0.1 config plus one person: Dana opens dev and a people-only level, ops, without the server.
    let config = repo
        .config("")
        .replace(
            "[machines]",
            &format!(
                "[people]\ndana = {{ key = \"{}\", levels = [\"dev\", \"ops\"] }}\n\n[machines]",
                dana.public
            ),
        )
        .replace(
            "path = \"ops.env\"\nlevel = \"production\"",
            "path = \"ops.env\"\nlevel = \"ops\"",
        );
    std::fs::write(repo.path("secrets/config.toml"), &config).unwrap();
    repo.set("dev", "A", "a");
    repo.set("production/api", "P", "p");
    let r = repo.run_env(
        &["set", "ops", "O"],
        "o",
        &[("KEYKO_KEY_FILE", dana_file.as_str())],
    );
    assert!(r.ok(), "{}", r.stderr);
    assert!(repo.run(&["check"]).ok());
    let yaml = repo.read("secrets/.sops.yaml");
    assert!(
        yaml.contains(&format!(
            "- {} # level dev\n          - {} # person dana",
            repo.levels["dev"].public, dana.public
        )),
        "{yaml}"
    );

    repo.server.requests.lock().unwrap().clear();
    let as_dana = [("KEYKO_KEY_FILE", dana_file.as_str())];
    assert_eq!(repo.value("dev", "A", &as_dana).stdout, "a");
    assert_eq!(repo.value("ops", "O", &as_dana).stdout, "o");
    assert!(repo.requests().is_empty(), "{:?}", repo.requests());
    // Levels Dana does not have still come from the key server.
    assert_eq!(repo.value("production/api", "P", &as_dana).stdout, "p");
    assert_eq!(repo.requests(), ["/v1/keys/demo?levels=production"]);
    // People who use the key server still open dev; ops is Dana's alone.
    assert_eq!(repo.value("dev", "A", &[]).stdout, "a");
    let r = repo.run(&["run", "ops", "--", "true"]);
    assert!(
        r.stderr
            .contains("level ops of demo opens with personal keys"),
        "{}",
        r.stderr
    );
    assert!(r.stderr.contains("run: keyko join"), "{}", r.stderr);
    let who = repo.run_env(&["whoami"], "", &as_dana);
    assert!(
        who.stdout
            .starts_with("person: dana (levels: dev, ops)\nlogin: alice@example.com"),
        "{}",
        who.stdout
    );
    let r = repo.run(&["rotate-level", "ops", "--yes", "--out", "x.txt"]);
    assert!(
        r.stderr.contains("keyko people remove NAME --levels ops"),
        "{}",
        r.stderr
    );
    // Giving a people-only level a shared key makes it mixed.
    let out = repo.path("ops-key.txt");
    let r = repo.run(&[
        "keygen",
        "--level",
        "ops",
        "--yes",
        "--out",
        out.to_str().unwrap(),
    ]);
    assert!(r.ok(), "{}", r.stderr);
    let r = repo.run_env(&["rekey"], "", &as_dana);
    assert!(r.ok(), "{}", r.stderr);
    assert!(repo.run(&["check"]).ok());
    // Added to the config by hand, without re-encrypting: the error says what is missing.
    let fay = key();
    let fay_file = key_file(&repo, "fay", &fay);
    let config = repo.read("secrets/config.toml").replace(
        "[people]\n",
        &format!(
            "[people]\nfay = {{ key = \"{}\", levels = [\"dev\"] }}\n",
            fay.public
        ),
    );
    std::fs::write(repo.path("secrets/config.toml"), config).unwrap();
    let r = repo.run_env(
        &["run", "dev", "--", "true"],
        "",
        &[("KEYKO_KEY_FILE", fay_file.as_str())],
    );
    assert!(
        r.stderr.contains("secrets/dev.env is not encrypted for fay yet; someone who can open level dev must run keyko rekey"),
        "{}",
        r.stderr
    );
}

#[test]
fn a_person_key_in_age_key_txt_works_for_agents() {
    if !has_sops() {
        return;
    }
    // Projects that listed people under [machines] and kept their key in .age/key.txt: moved to
    // [people], the same file just works, for agents too (dev only).
    let repo = Repo::new();
    let erin = key();
    let config = repo.config("").replace(
        "[machines]",
        &format!(
            "[people]\nerin = {{ key = \"{}\", levels = [\"dev\", \"production\"] }}\n\n[machines]",
            erin.public
        ),
    );
    std::fs::write(repo.path("secrets/config.toml"), &config).unwrap();
    repo.set("dev", "A", "a");
    repo.set("production/api", "P", "p");
    std::fs::create_dir_all(repo.path(".age")).unwrap();
    std::fs::write(repo.path(".age/key.txt"), format!("{}\n", erin.private)).unwrap();
    let mut cmd = repo.command(
        &["run", "dev", "--", "sh", "-c", "printf %s $A"],
        &[("KEYKO_SERVER", "off"), ("CLAUDECODE", "1")],
    );
    cmd.env_remove("KEYKO_BREAK_GLASS_KEY_FILE");
    let r: Run = cmd.output().unwrap().into();
    assert!(r.ok(), "{}", r.stderr);
    assert_eq!(r.stdout, "a");
    // A break-glass key there is still never used by agents.
    std::fs::write(
        repo.path(".age/key.txt"),
        format!("{}\n", repo.break_glass.private),
    )
    .unwrap();
    let mut cmd = repo.command(
        &["run", "dev", "--", "true"],
        &[("KEYKO_SERVER", "off"), ("CLAUDECODE", "1")],
    );
    cmd.env_remove("KEYKO_BREAK_GLASS_KEY_FILE");
    assert!(!cmd.status().unwrap().success());
}

/// A project where alice's registered key is in `.age/key.txt` and her personal key is another.
/// Returns the repo and the paths of the project key and the personal key.
fn two_key_repo(registered: &Key, personal: &Key) -> (Repo, String, String) {
    let repo = Repo::new();
    std::fs::write(repo.path("secrets/config.toml"), people_config(registered)).unwrap();
    std::fs::create_dir_all(repo.path(".age")).unwrap();
    let project_file = repo.path(".age/key.txt");
    let personal_file = repo.path(".age/personal.txt");
    for (path, k) in [(&project_file, registered), (&personal_file, personal)] {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(path, format!("{}\n", k.private)).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let text = |p: PathBuf| p.to_str().unwrap().to_string();
    (repo, text(project_file), text(personal_file))
}

#[test]
fn doctor_and_recovery_know_a_person_by_the_key_in_age_key_txt() {
    if !has_sops() {
        return;
    }
    let (alice, other) = (key(), key());
    let (repo, project_file, personal_file) = two_key_repo(&alice, &other);
    let mut env = vec![
        ("KEYKO_KEY_FILE", personal_file.as_str()),
        ("KEYKO_BREAK_GLASS_KEY_FILE", project_file.as_str()),
        ("KEYKO_SERVER", "off"),
    ];
    env.extend(GIT_ENV);
    repo.set_as("dev", "A", "a", &env);
    assert_eq!(repo.value("dev", "A", &env).stdout, "a");

    let knows_alice = |env: &[(&str, &str)]| {
        let who = json_of(&repo.run_env(&["whoami", "--json"], "", env));
        assert_eq!(who["data"]["person"], "alice", "{who}");
        let r = repo.run_env(&["doctor", "--json"], "", env);
        let v = json_of(&r);
        let items = doctor_items(&v, "Your key");
        assert!(
            items.iter().any(|i| i.1.contains("you are alice")),
            "{items:?}"
        );
        assert!(!r.all().contains("people add"), "{}", r.all());
        assert!(!r.all().contains("no key here"), "{}", r.all());
        assert!(
            items.iter().all(|i| i.0 == "ok" || i.0 == "info"),
            "{items:?}"
        );
        for level in who["data"]["levels"].as_array().unwrap() {
            let want = format!("{}: your key", level.as_str().unwrap());
            let access = doctor_items(&v, "Access");
            assert!(access.iter().any(|i| i.1 == want), "{want}: {access:?}");
        }
    };
    knows_alice(&env);
    // Without a personal key at all.
    let mut only_project = env.clone();
    only_project[0].1 = "/nonexistent/key.txt";
    knows_alice(&only_project);

    // A key_cmd that has not run stays that way.
    let marker = repo.path(".age/key_cmd-ran");
    let cmd = format!("touch {} && cat {personal_file}", marker.display());
    let mut with_cmd = env.clone();
    with_cmd[0].1 = "";
    with_cmd.push(("KEYKO_KEY_CMD", &cmd));
    let v = json_of(&repo.run_env(&["doctor", "--json"], "", &with_cmd));
    assert!(!marker.exists());
    let items = doctor_items(&v, "Your key");
    assert!(
        items.iter().any(|i| i.1.contains("you are alice")),
        "{items:?}"
    );

    // The recovery code holds the registered key, not the other one.
    git_out(&repo.root, &["add", "secrets"]);
    git_out(&repo.root, &["commit", "-q", "-m", "secrets"]);
    let r = repo.run_env(&["recovery", "setup", "--no-push"], "", &env);
    assert!(r.ok(), "{}", r.stderr);
    let code = recovery_code(&r.stdout);
    let plain =
        keyko_core::decrypt_passphrase(&repo.read("secrets/recovery/alice.age"), &code).unwrap();
    assert!(plain.contains(&alice.private) && !plain.contains(&other.private));

    // Locked: the .pub file is enough. Without it, doctor does not guess or suggest a new key.
    let mut locking = env.clone();
    locking.push(("KEYKO_PASSPHRASE", "pw"));
    let r = repo.run_env(&["keygen", "--lock", "--out", &project_file], "", &locking);
    assert!(r.ok(), "{}", r.stderr);
    knows_alice(&env);
    std::fs::remove_file(format!("{project_file}.pub")).unwrap();
    let r = repo.run_env(&["doctor", "--json"], "", &env);
    assert!(!r.all().contains("people add"), "{}", r.all());
    let items = doctor_items(&json_of(&r), "Your key");
    assert!(
        items
            .iter()
            .any(|i| i.1.contains(&project_file) && i.2.as_deref() == Some("keyko whoami")),
        "{items:?}"
    );

    // A key that really is not in [people] still gets the command that adds it.
    let mut stranger = env.clone();
    stranger[1].1 = "/nonexistent/key.txt";
    let r = repo.run_env(&["doctor"], "", &stranger);
    assert!(r.stdout.contains("keyko people add"), "{}", r.stdout);
}

#[test]
fn upgrades_a_registered_key_in_age_key_txt_to_the_personal_key() {
    if !has_sops() {
        return;
    }
    for locked in [false, true] {
        let (alice, personal) = (legacy_key(), key());
        let (repo, project_file, personal_file) = two_key_repo(&alice, &personal);
        let mut env = vec![
            ("KEYKO_KEY_FILE", personal_file.as_str()),
            ("KEYKO_BREAK_GLASS_KEY_FILE", project_file.as_str()),
            ("KEYKO_SERVER", "off"),
            ("KEYKO_PASSPHRASE", "pw"),
        ];
        env.extend(GIT_ENV);
        repo.set_as("dev", "A", "a", &env);
        let v = json_of(&repo.run_env(&["doctor", "--json"], "", &env));
        let items = doctor_items(&v, "Your key");
        assert!(
            items
                .iter()
                .any(|i| i.2.as_deref() == Some("keyko keygen --upgrade")),
            "{items:?}"
        );
        if locked {
            let r = repo.run_env(&["keygen", "--lock"], "", &env);
            assert!(r.ok(), "{}", r.stderr);
        }
        let r = repo.run_env(&["keygen", "--upgrade"], "", &env);
        assert!(r.ok(), "locked {locked}: {}", r.stderr);
        assert!(
            r.stderr.contains("upgraded alice"),
            "locked {locked}: {}",
            r.all()
        );
        let config = repo.read("secrets/config.toml");
        assert!(config.contains(&personal.public) && !config.contains(&alice.public));
        env[1].1 = "/nonexistent/key.txt";
        assert_eq!(repo.value("dev", "A", &env).stdout, "a", "locked {locked}");
    }

    // Already post-quantum in .age/key.txt: nothing in the project changes.
    let (alice, personal) = (key(), key());
    let (repo, project_file, personal_file) = two_key_repo(&alice, &personal);
    let env = [
        ("KEYKO_KEY_FILE", personal_file.as_str()),
        ("KEYKO_BREAK_GLASS_KEY_FILE", project_file.as_str()),
        ("KEYKO_SERVER", "off"),
    ];
    let before = repo.read("secrets/config.toml");
    let r = repo.run_env(&["keygen", "--upgrade"], "", &env);
    assert!(
        r.ok() && r.stdout.contains("already uses a post-quantum key"),
        "{}",
        r.all()
    );
    assert_eq!(before, repo.read("secrets/config.toml"));
}

#[test]
fn init_starts_a_project_opened_by_your_own_key() {
    if !has_sops() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("My App");
    std::fs::create_dir_all(root.join("web")).unwrap();
    git(&root, &["init", "-q", "-b", "main"]);
    let key_file = tmp.path().join("config/keyko/key.txt");
    let keyko = |args: &[&str], input: &str| -> Run {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_keyko"));
        cmd.args(args)
            .current_dir(root.join("web"))
            .env_remove("KEYKO_AGENT")
            .env_remove("AI_AGENT")
            .env_remove("CODING_AGENT")
            .env_remove("CLAUDECODE")
            .env_remove("CODEX_CI")
            .env_remove("CODEX_SANDBOX")
            .env_remove("GEMINI_CLI")
            .env_remove("OPENCODE")
            .env_remove("CURSOR_AGENT")
            .env_remove("CLINE_ACTIVE")
            .env_remove("AIDER")
            .env_remove("AMP_CURRENT_THREAD_ID")
            .env_remove("ANTIGRAVITY_AGENT")
            .env_remove("SOPS_AGE_KEY")
            .env_remove("SOPS_AGE_KEY_FILE")
            .env("KEYKO_KEY_FILE", &key_file)
            .env("KEYKO_BREAK_GLASS_KEY_FILE", tmp.path().join("none"))
            .env("KEYKO_SERVER", "off")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap().into()
    };
    let r = keyko(&["names", "dev"], "");
    assert!(
        r.stderr.contains("start one with: keyko init"),
        "{}",
        r.stderr
    );
    let r = keyko(&["init", "--name", "alice"], "");
    assert!(r.ok(), "{}", r.stderr);
    let config = std::fs::read_to_string(root.join("secrets/config.toml")).unwrap();
    assert!(config.contains("project = \"my-app\""), "{config}");
    assert!(config.contains("require_pq = true"), "{config}");
    assert!(config.contains("age1pq1"), "{config}");
    assert!(key_file.is_file());
    assert!(keyko(&["set", "dev", "A"], "a").ok());
    let r = keyko(&["run", "dev", "--", "sh", "-c", "printf %s $A"], "");
    assert_eq!(r.stdout, "a", "{}", r.stderr);
    assert!(keyko(&["check"], "").ok());
    assert!(!keyko(&["init"], "").ok());
    assert!(
        keyko(&["join"], "")
            .stdout
            .starts_with("You are alice in my-app")
    );
}

#[test]
fn legacy_x25519_keys_remain_compatible_and_warn_on_check() {
    if !has_sops() {
        return;
    }
    let repo = Repo::new();
    let alice = legacy_key();
    let legacy_dev = legacy_key();
    let legacy_prod = legacy_key();
    let legacy_bg = legacy_key();
    let legacy_pages = legacy_key();
    {
        let mut held = repo.held.lock().unwrap();
        held.insert("dev".into(), legacy_dev.private.clone());
        held.insert("production".into(), legacy_prod.private.clone());
    }
    let config = format!(
        r#"project = "demo"
break_glass = ["{bg}"]

[levels]
dev = "{dev}"
production = "{prod}"

[people]
alice = {{ key = "{alice}", levels = ["dev"] }}

[machines]
pages = "{pages}"

[[files]]
path = "dev.env"
level = "dev"

[[files]]
path = "*"
level = "production"
machines = ["pages"]

[[branches]]
branch = "main"
env = "production"
"#,
        bg = legacy_bg.public,
        dev = legacy_dev.public,
        prod = legacy_prod.public,
        alice = alice.public,
        pages = legacy_pages.public,
    );
    std::fs::write(repo.path("secrets/config.toml"), &config).unwrap();
    let alice_file = key_file(&repo, "alice", &alice);
    let as_alice = [
        ("KEYKO_KEY_FILE", alice_file.as_str()),
        ("KEYKO_SERVER", "off"),
    ];
    repo.set_as("dev", "A", "1", &as_alice);
    repo.set("production/api", "S", "s");
    assert_eq!(repo.value("dev", "A", &as_alice).stdout, "1");
    assert_eq!(repo.value("production/api", "S", &[]).stdout, "s");

    let check = repo.run(&["check"]);
    assert!(check.ok(), "{}", check.stderr);
    assert!(check.stderr.contains("legacy X25519"), "{}", check.stderr);

    let strict = repo.run(&["check", "--strict"]);
    assert!(!strict.ok());
    assert!(strict.stderr.contains("legacy X25519"), "{}", strict.stderr);

    let recipients = repo.run(&["recipients", "dev"]).stdout;
    assert!(
        recipients.contains("(level dev, legacy x25519)")
            && recipients.contains("(person alice, legacy x25519)"),
        "{recipients}"
    );
    let people = repo.run(&["people"]).stdout;
    assert!(people.contains("(legacy x25519)"), "{people}");

    std::fs::write(
        repo.path("secrets/config.toml"),
        format!("require_pq = true\n{config}"),
    )
    .unwrap();
    let forced = repo.run(&["check"]);
    assert!(!forced.ok());
    assert!(
        forced.stderr.contains("require_pq = true"),
        "{}",
        forced.stderr
    );
}

#[test]
fn upgrades_personal_key_to_pq_without_breaking_other_repos() {
    if !has_sops() {
        return;
    }
    let alice = legacy_key();
    let repo_a = Repo::new();
    let repo_b = Repo::new();
    std::fs::write(repo_a.path("secrets/config.toml"), people_config(&alice)).unwrap();
    std::fs::write(repo_b.path("secrets/config.toml"), people_config(&alice)).unwrap();

    let alice_file = repo_a._tmp.path().join("alice-personal-key.txt");
    std::fs::write(&alice_file, format!("# alice\n{}\n", alice.private)).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&alice_file, std::fs::Permissions::from_mode(0o600)).unwrap();

    let as_alice = [
        ("KEYKO_KEY_FILE", alice_file.to_str().unwrap()),
        ("KEYKO_SERVER", "off"),
    ];
    repo_a.set_as("dev", "A", "secret_a", &as_alice);
    repo_b.set_as("dev", "B", "secret_b", &as_alice);
    let enc_line = |text: &str, name: &str| {
        text.lines()
            .find(|l| l.starts_with(&format!("{name}=ENC[")))
            .unwrap()
            .to_string()
    };
    let a_before = enc_line(&repo_a.read("secrets/dev.env"), "A");

    // Agents cannot upgrade personal keys.
    let agent = [as_alice[0], as_alice[1], ("CLAUDECODE", "1")];
    let denied = repo_a.run_env(&["keygen", "--upgrade"], "", &agent);
    assert!(!denied.ok());
    assert!(
        denied
            .stderr
            .contains("agents cannot upgrade personal keys"),
        "{}",
        denied.stderr
    );

    // Upgrade in repo_a: adds a PQ key above the legacy key and migrates repo_a.
    let upgraded_a = repo_a.run_env(&["keygen", "--upgrade"], "", &as_alice);
    assert!(upgraded_a.ok(), "{}", upgraded_a.stderr);
    assert_eq!(
        std::fs::metadata(&alice_file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let key_lines: Vec<String> = std::fs::read_to_string(&alice_file)
        .unwrap()
        .lines()
        .filter(|l| l.starts_with("AGE-SECRET-KEY-"))
        .map(str::to_string)
        .collect();
    assert_eq!(key_lines.len(), 2, "{key_lines:?}");
    assert!(key_lines[0].starts_with("AGE-SECRET-KEY-PQ-1"));
    assert_eq!(key_lines[1], alice.private);
    let pq_pub = keyko_core::public_key_of(&key_lines[0]).unwrap();

    let cfg_a = repo_a.read("secrets/config.toml");
    assert!(cfg_a.contains(&pq_pub), "{cfg_a}");
    assert!(!cfg_a.contains(&alice.public), "{cfg_a}");
    assert_ne!(a_before, enc_line(&repo_a.read("secrets/dev.env"), "A"));
    assert_eq!(repo_a.value("dev", "A", &as_alice).stdout, "secret_a");
    assert!(repo_a.run(&["check", "--strict"]).ok());
    assert!(
        !repo_a
            .run_env(
                &["run", "dev", "--", "true"],
                "",
                &[("SOPS_AGE_KEY", alice.private.as_str())],
            )
            .ok()
    );

    // Unmigrated repo_b still opens with the same key file.
    assert_eq!(repo_b.value("dev", "B", &as_alice).stdout, "secret_b");

    // Upgrade in repo_b reuses the same PQ key without appending another key.
    let upgraded_b = repo_b.run_env(&["keygen", "--upgrade"], "", &as_alice);
    assert!(upgraded_b.ok(), "{}", upgraded_b.stderr);
    let key_lines_after: Vec<String> = std::fs::read_to_string(&alice_file)
        .unwrap()
        .lines()
        .filter(|l| l.starts_with("AGE-SECRET-KEY-"))
        .map(str::to_string)
        .collect();
    assert_eq!(key_lines_after, key_lines);
    assert!(repo_b.read("secrets/config.toml").contains(&pq_pub));
    assert_eq!(repo_b.value("dev", "B", &as_alice).stdout, "secret_b");
    assert!(repo_b.run(&["check", "--strict"]).ok());

    // Running again in repo_b reports that it already uses a PQ key.
    let again = repo_b.run_env(&["keygen", "--upgrade"], "", &as_alice);
    assert!(again.ok(), "{}", again.stderr);
    assert!(
        again.stdout.contains("already uses a post-quantum key"),
        "{}",
        again.stdout
    );
}

#[test]
fn rekey_rotates_data_keys_with_flag_and_when_leaving_legacy_keys() {
    if !has_sops() {
        return;
    }
    let enc_line = |text: &str, name: &str| {
        text.lines()
            .find(|l| l.starts_with(&format!("{name}=ENC[")))
            .unwrap()
            .to_string()
    };

    // Explicit --rotate generates a fresh data key even when recipients did not change.
    let repo = Repo::new();
    repo.set("dev", "A", "1");
    let initial_enc = enc_line(&repo.read("secrets/dev.env"), "A");
    assert!(repo.run(&["rekey"]).ok());
    assert_eq!(initial_enc, enc_line(&repo.read("secrets/dev.env"), "A"));
    let rotated = repo.run(&["rekey", "--rotate"]);
    assert!(rotated.ok(), "{}", rotated.stderr);
    assert_ne!(initial_enc, enc_line(&repo.read("secrets/dev.env"), "A"));
    assert_eq!(repo.value("dev", "A", &[]).stdout, "1");

    // Replacing a legacy key with a PQ key rotates data keys automatically on plain `rekey`.
    let repo = Repo::new();
    let old_legacy = legacy_key();
    repo.held
        .lock()
        .unwrap()
        .insert("dev".into(), old_legacy.private.clone());
    let pq_dev = repo.levels["dev"].public.clone();
    let cfg = repo.read("secrets/config.toml");
    std::fs::write(
        repo.path("secrets/config.toml"),
        cfg.replace(&pq_dev, &old_legacy.public),
    )
    .unwrap();
    repo.set("dev", "A", "1");
    let before_enc = enc_line(&repo.read("secrets/dev.env"), "A");

    // Migrate config to PQ and keep both keys on the server during rekey.
    std::fs::write(repo.path("secrets/config.toml"), &cfg).unwrap();
    repo.held.lock().unwrap().insert(
        "dev".into(),
        format!("{},{}", repo.levels["dev"].private, old_legacy.private),
    );
    let r = repo.run(&["rekey"]);
    assert!(r.ok(), "{}", r.stderr);
    assert!(r.stderr.contains("rotated data keys for"), "{}", r.stderr);
    assert!(!before_enc.is_empty());
    assert_ne!(before_enc, enc_line(&repo.read("secrets/dev.env"), "A"));
    assert!(repo.run(&["check", "--strict"]).ok());
    assert_eq!(repo.value("dev", "A", &[]).stdout, "1");
    assert!(
        !repo
            .run_env(
                &["run", "dev", "--", "true"],
                "",
                &[("SOPS_AGE_KEY", old_legacy.private.as_str())],
            )
            .ok()
    );
}

#[test]
fn require_pq_blocks_check_and_writes_while_allowing_migration() {
    if !has_sops() {
        return;
    }
    let alice = legacy_key();
    let bob = legacy_key();
    let repo = Repo::new();
    std::fs::write(repo.path("secrets/config.toml"), people_config(&alice)).unwrap();
    let alice_file = key_file(&repo, "alice", &alice);
    let as_alice = [
        ("KEYKO_KEY_FILE", alice_file.as_str()),
        ("KEYKO_SERVER", "off"),
    ];
    repo.set_as("dev", "A", "1", &as_alice);

    // Enable require_pq = true while Alice still has a legacy key.
    let cfg = repo.read("secrets/config.toml");
    std::fs::write(
        repo.path("secrets/config.toml"),
        format!("require_pq = true\n{cfg}"),
    )
    .unwrap();

    let check = repo.run(&["check"]);
    assert!(!check.ok());
    assert!(
        check.stderr.contains("require_pq = true"),
        "{}",
        check.stderr
    );

    let set = repo.run_env(&["set", "dev", "B"], "2", &as_alice);
    assert!(!set.ok());
    assert!(set.stderr.contains("require_pq = true"), "{}", set.stderr);

    let add_bob = repo.run_env(
        &["people", "add", "bob", &bob.public, "--levels", "dev"],
        "",
        &as_alice,
    );
    assert!(!add_bob.ok());
    assert!(
        add_bob.stderr.contains("require_pq = true"),
        "{}",
        add_bob.stderr
    );

    // Migration via keygen --upgrade still succeeds and leaves check passing.
    let upgrade = repo.run_env(&["keygen", "--upgrade"], "", &as_alice);
    assert!(upgrade.ok(), "{}", upgrade.stderr);
    assert!(repo.run(&["check"]).ok());
    assert_eq!(repo.value("dev", "A", &as_alice).stdout, "1");

    // Same for level keys: require_pq = true still allows rotate-level to migrate a legacy level.
    let level_repo = Repo::new();
    let legacy_dev = legacy_key();
    level_repo
        .held
        .lock()
        .unwrap()
        .insert("dev".into(), legacy_dev.private.clone());
    let pq_dev = level_repo.levels["dev"].public.clone();
    let cfg = level_repo.read("secrets/config.toml");
    std::fs::write(
        level_repo.path("secrets/config.toml"),
        cfg.replace(&pq_dev, &legacy_dev.public),
    )
    .unwrap();
    level_repo.set("dev", "X", "x");
    let cfg = level_repo.read("secrets/config.toml");
    std::fs::write(
        level_repo.path("secrets/config.toml"),
        format!("require_pq = true\n{cfg}"),
    )
    .unwrap();
    assert!(!level_repo.run(&["check"]).ok());
    let out = level_repo.path("new-dev.txt");
    let rot = level_repo.run(&[
        "rotate-level",
        "dev",
        "--yes",
        "--out",
        out.to_str().unwrap(),
    ]);
    assert!(rot.ok(), "{}", rot.stderr);
    assert!(level_repo.run(&["check"]).ok());
}

#[test]
fn warns_when_private_key_file_is_too_permissive() {
    if !has_sops() {
        return;
    }
    let alice = key();
    let repo = Repo::new();
    std::fs::write(repo.path("secrets/config.toml"), people_config(&alice)).unwrap();
    let alice_file = key_file(&repo, "alice", &alice);
    let as_alice = [
        ("KEYKO_KEY_FILE", alice_file.as_str()),
        ("KEYKO_SERVER", "off"),
    ];
    repo.set_as("dev", "A", "1", &as_alice);

    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&alice_file, std::fs::Permissions::from_mode(0o644)).unwrap();
    let permissive = repo.run_env(&["run", "dev", "--", "true"], "", &as_alice);
    assert!(permissive.ok(), "{}", permissive.stderr);
    assert!(
        permissive.stderr.contains("permissions 0644") && permissive.stderr.contains("chmod 600"),
        "{}",
        permissive.stderr
    );

    std::fs::set_permissions(&alice_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let strict = repo.run_env(&["run", "dev", "--", "true"], "", &as_alice);
    assert!(strict.ok(), "{}", strict.stderr);
    assert!(!strict.stderr.contains("permissions"), "{}", strict.stderr);
}

#[test]
fn locks_and_unlocks_personal_key_with_passphrase() {
    if !has_sops() {
        return;
    }
    let alice = key();
    let repo = Repo::new();
    std::fs::write(repo.path("secrets/config.toml"), people_config(&alice)).unwrap();
    let alice_file = key_file(&repo, "alice", &alice);
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&alice_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let as_alice = [
        ("KEYKO_KEY_FILE", alice_file.as_str()),
        ("KEYKO_SERVER", "off"),
    ];
    repo.set_as("dev", "A", "secret_a", &as_alice);

    // Lock the personal key file with a passphrase.
    let mut with_pass = as_alice.to_vec();
    with_pass.push(("KEYKO_PASSPHRASE", "test-passphrase"));
    let lock = repo.run_env(&["keygen", "--lock"], "", &with_pass);
    assert!(lock.ok(), "{}", lock.stderr);
    let locked_text = std::fs::read_to_string(&alice_file).unwrap();
    assert!(locked_text.starts_with("-----BEGIN AGE ENCRYPTED FILE-----"));
    assert!(!locked_text.contains("AGE-SECRET-KEY-"));
    assert_eq!(
        std::fs::metadata(&alice_file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let sidecar = format!("{alice_file}.pub");
    assert_eq!(
        std::fs::read_to_string(&sidecar).unwrap().trim(),
        alice.public
    );

    // whoami reads the public sidecar without needing KEYKO_PASSPHRASE.
    let who = repo.run_env(&["whoami"], "", &as_alice);
    assert!(who.ok(), "{}", who.stderr);
    assert!(who.stdout.contains("person: alice"), "{}", who.stdout);

    // Opening secrets requires the right passphrase, and agents cannot unlock it.
    assert!(
        !repo
            .run_env(&["run", "dev", "--", "true"], "", &as_alice)
            .ok()
    );
    let mut wrong_pass = as_alice.to_vec();
    wrong_pass.push(("KEYKO_PASSPHRASE", "wrong"));
    assert!(
        !repo
            .run_env(&["run", "dev", "--", "true"], "", &wrong_pass)
            .ok()
    );
    assert_eq!(repo.value("dev", "A", &with_pass).stdout, "secret_a");

    let mut agent_pass = with_pass.clone();
    agent_pass.push(("CLAUDECODE", "1"));
    let agent = repo.run_env(&["run", "dev", "--", "true"], "", &agent_pass);
    assert!(!agent.ok());
    assert!(
        agent.stderr.contains("agents cannot unlock it"),
        "{}",
        agent.stderr
    );

    // Unlock restores plaintext mode 0600 and removes the .pub sidecar.
    let unlock = repo.run_env(&["keygen", "--unlock"], "", &with_pass);
    assert!(unlock.ok(), "{}", unlock.stderr);
    let unlocked_text = std::fs::read_to_string(&alice_file).unwrap();
    assert!(unlocked_text.contains("AGE-SECRET-KEY-"));
    assert!(!std::path::Path::new(&sidecar).exists());
    assert_eq!(
        std::fs::metadata(&alice_file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(repo.value("dev", "A", &as_alice).stdout, "secret_a");

    // Break-glass key created with --passphrase creates an armored key + .pub sidecar and opens files.
    let bg_repo = Repo::new();
    let bg_path = bg_repo.path(".age/key.txt");
    let bg_gen = bg_repo.run_env(
        &["keygen", "--passphrase", "--out", bg_path.to_str().unwrap()],
        "",
        &[("KEYKO_PASSPHRASE", "bg-secret")],
    );
    assert!(bg_gen.ok(), "{}", bg_gen.stderr);
    let bg_pub = bg_gen.stdout.lines().last().unwrap().trim().to_string();
    assert!(bg_pub.starts_with("age1pq1"));
    assert!(
        std::fs::read_to_string(&bg_path)
            .unwrap()
            .starts_with("-----BEGIN AGE ENCRYPTED FILE-----")
    );
    let bg_sidecar = bg_repo.path(".age/key.txt.pub");
    assert_eq!(std::fs::read_to_string(&bg_sidecar).unwrap().trim(), bg_pub);
    let cfg = bg_repo
        .read("secrets/config.toml")
        .replace(&bg_repo.break_glass.public, &bg_pub);
    std::fs::write(bg_repo.path("secrets/config.toml"), cfg).unwrap();
    bg_repo.set("production/api", "S", "topsecret");

    let mut cmd = bg_repo.command(
        &[
            "run",
            "production/api",
            "--",
            "sh",
            "-c",
            "printf %s \"$S\"",
        ],
        &[("KEYKO_SERVER", "off"), ("KEYKO_PASSPHRASE", "bg-secret")],
    );
    cmd.env_remove("KEYKO_BREAK_GLASS_KEY_FILE");
    let opened: Run = cmd.output().unwrap().into();
    assert!(opened.ok(), "{}", opened.stderr);
    assert_eq!(opened.stdout, "topsecret");
}

#[test]
fn refuses_plain_http_key_server_outside_loopback() {
    let repo = Repo::new();
    let r = repo.run_env(
        &["whoami"],
        "",
        &[("KEYKO_SERVER", "http://keyko.example.ts.net")],
    );
    assert!(!r.ok());
    assert!(
        r.stderr.contains("refusing plain HTTP key server"),
        "{}",
        r.stderr
    );
}

#[test]
fn warns_when_secret_exceeds_max_age_days() {
    if !has_sops() {
        return;
    }
    let repo = Repo::new();
    std::fs::write(
        repo.path("secrets/config.toml"),
        format!("max_age_days = 90\n{}", repo.config("")),
    )
    .unwrap();
    repo.set("dev", "A", "1");

    let fresh = repo.run(&["check"]);
    assert!(fresh.ok(), "{}", fresh.stderr);
    assert!(!fresh.stderr.contains("max_age_days"), "{}", fresh.stderr);

    let env_text = repo.read("secrets/dev.env");
    let stale_line = env_text
        .lines()
        .find(|l| l.starts_with("sops_lastmodified="))
        .unwrap()
        .to_string();
    std::fs::write(
        repo.path("secrets/dev.env"),
        env_text.replace(&stale_line, "sops_lastmodified=2020-01-01T00:00:00Z"),
    )
    .unwrap();

    let stale = repo.run(&["check"]);
    assert!(stale.ok(), "{}", stale.stderr);
    assert!(
        stale.stderr.contains("max_age_days = 90") && stale.stderr.contains("keyko rekey --rotate"),
        "{}",
        stale.stderr
    );
}

#[test]
fn installs_pre_commit_hook_that_blocks_unencrypted_secrets() {
    if !has_sops() {
        return;
    }
    let repo = Repo::new();
    repo.set("dev", "A", "1");

    // Agents cannot install git hooks.
    let agent = repo.run_env(&["install-hook"], "", &[("CLAUDECODE", "1")]);
    assert!(!agent.ok());
    assert!(
        agent.stderr.contains("agents cannot install git hooks"),
        "{}",
        agent.stderr
    );

    let install = repo.run(&["install-hook"]);
    assert!(install.ok(), "{}", install.stderr);
    let hook = repo.path(".git/hooks/pre-commit");
    assert!(hook.is_file());
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        std::fs::metadata(&hook).unwrap().permissions().mode() & 0o777,
        0o755
    );

    let bin_dir = Path::new(env!("CARGO_BIN_EXE_keyko")).parent().unwrap();
    let path = std::env::join_paths(std::iter::once(bin_dir.to_path_buf()).chain(
        std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()),
    ))
    .unwrap();
    let run_git = |args: &[&str]| -> Run {
        Command::new("git")
            .args(args)
            .current_dir(&repo.root)
            .envs(GIT_ENV)
            .env("PATH", &path)
            .output()
            .unwrap()
            .into()
    };

    // Plaintext file under secrets/ is blocked by the hook.
    std::fs::write(repo.path("secrets/leak.env"), "SECRET=plain\n").unwrap();
    assert!(run_git(&["add", "secrets"]).ok());
    let blocked = run_git(&["commit", "-q", "-m", "leak"]);
    assert!(!blocked.ok(), "{}", blocked.all());
    assert!(
        blocked.stderr.contains("is not encrypted with sops"),
        "{}",
        blocked.stderr
    );

    // Removing the plaintext file lets the commit pass.
    std::fs::remove_file(repo.path("secrets/leak.env")).unwrap();
    assert!(run_git(&["add", "-A", "secrets"]).ok());
    let ok_commit = run_git(&["commit", "-q", "-m", "ok"]);
    assert!(ok_commit.ok(), "{}", ok_commit.all());

    // Custom existing hook is preserved unless --force is passed.
    std::fs::write(&hook, "#!/bin/sh\nexit 0\n").unwrap();
    let refused = repo.run(&["install-hook"]);
    assert!(!refused.ok());
    assert!(refused.stderr.contains("--force"), "{}", refused.stderr);
    let forced = repo.run(&["install-hook", "--force"]);
    assert!(forced.ok(), "{}", forced.stderr);
    assert!(
        std::fs::read_to_string(&hook)
            .unwrap()
            .contains("# keyko pre-commit hook")
    );
}

fn detected_sops_tag() -> String {
    let out = Command::new("sops")
        .args(["--version", "--disable-version-check"])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let ver = text
        .split_whitespace()
        .nth(1)
        .unwrap_or("3.13.3")
        .split('-')
        .next()
        .unwrap();
    format!("v{ver}")
}

fn clean_osv_mock() -> Fake {
    serve(Box::new(|req: &Request| {
        if req.path == "/v1/querybatch" {
            let body: Value = serde_json::from_str(&req.body).unwrap();
            let queries = body["queries"].as_array().unwrap();
            let pairs: Vec<(&str, &str)> = queries
                .iter()
                .map(|q| {
                    (
                        q["package"]["ecosystem"].as_str().unwrap(),
                        q["package"]["name"].as_str().unwrap(),
                    )
                })
                .collect();
            assert!(pairs.contains(&("crates.io", "keyko")), "{pairs:?}");
            assert!(pairs.contains(&("crates.io", "keyko-core")), "{pairs:?}");
            assert!(pairs.contains(&("npm", "@pokedotdev/keyko")), "{pairs:?}");
            assert!(pairs.contains(&("crates.io", "age")), "{pairs:?}");
            assert!(
                pairs
                    .iter()
                    .any(|(eco, n)| *eco == "Go" && n.starts_with("github.com/getsops/sops")),
                "{pairs:?}"
            );
            let empty: Vec<Value> = vec![json!({}); queries.len()];
            (200, json!({"results": empty}).to_string())
        } else {
            (404, "{}".into())
        }
    }))
}

fn current_github_mock(keyko_tag: String, sops_tag: String) -> Fake {
    serve_with_headers(Box::new(move |req: &Request| match req.path.as_str() {
        "/pokedotdev/keyko/releases/latest" => (
            302,
            vec![(
                "Location".into(),
                format!("https://github.com/pokedotdev/keyko/releases/tag/{keyko_tag}"),
            )],
            String::new(),
        ),
        "/getsops/sops/releases/latest" => (
            302,
            vec![(
                "Location".into(),
                format!("https://github.com/getsops/sops/releases/tag/{sops_tag}"),
            )],
            String::new(),
        ),
        _ => (404, Vec::new(), String::new()),
    }))
}

#[test]
fn audit_clean_caches_results_and_respects_no_cache() {
    if !has_sops() {
        return;
    }
    let repo = Repo::new();
    repo.set("dev", "A", "1");
    let osv = clean_osv_mock();
    let gh = current_github_mock(
        format!("v{}", env!("CARGO_PKG_VERSION")),
        detected_sops_tag(),
    );
    let env = [
        ("KEYKO_OSV_URL", osv.url.as_str()),
        ("KEYKO_GITHUB_URL", gh.url.as_str()),
    ];

    let first = repo.run_env(&["audit"], "", &env);
    assert!(first.ok(), "{}{}", first.stdout, first.stderr);
    assert!(first.stdout.contains("keyko audit ("), "{}", first.stdout);
    assert!(
        first.stdout.contains("OK: 0 error(s), 0 warning(s)"),
        "{}",
        first.stdout
    );
    assert_eq!(osv.requests.lock().unwrap().len(), 1);
    assert_eq!(gh.requests.lock().unwrap().len(), 2);

    let cache_file = repo.path(".xdg-cache/keyko/audit-cache.json");
    assert!(cache_file.is_file());
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        std::fs::metadata(&cache_file).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let cached = repo.run_env(&["audit", "--json"], "", &env);
    assert!(cached.ok(), "{}{}", cached.stdout, cached.stderr);
    let parsed: Value = serde_json::from_str(&cached.stdout).unwrap();
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["cached"], true);
    assert_eq!(parsed["summary"]["errors"], 0);
    assert_eq!(parsed["summary"]["warnings"], 0);
    assert_eq!(osv.requests.lock().unwrap().len(), 1);
    assert_eq!(gh.requests.lock().unwrap().len(), 2);

    let fresh = repo.run_env(&["audit", "--json", "--no-cache"], "", &env);
    assert!(fresh.ok(), "{}{}", fresh.stdout, fresh.stderr);
    let parsed: Value = serde_json::from_str(&fresh.stdout).unwrap();
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["cached"], false);
    assert_eq!(osv.requests.lock().unwrap().len(), 2);
    assert_eq!(gh.requests.lock().unwrap().len(), 4);
}

#[test]
fn audit_reports_keyko_advisory_as_error_and_sanitizes_output() {
    if !has_sops() {
        return;
    }
    let repo = Repo::new();
    repo.set("dev", "A", "1");
    let osv = serve(Box::new(|req: &Request| {
        match req.path.as_str() {
        "/v1/querybatch" => {
            let body: Value = serde_json::from_str(&req.body).unwrap();
            let results: Vec<Value> = body["queries"]
                .as_array()
                .unwrap()
                .iter()
                .map(|q| {
                    let pkg = q["package"]["name"].as_str().unwrap();
                    if pkg == "keyko" || pkg == "@pokedotdev/keyko" {
                        json!({"vulns": [{"id": "GHSA-test-keyko-1"}]})
                    } else {
                        json!({})
                    }
                })
                .collect();
            (200, json!({"results": results}).to_string())
        }
        "/v1/vulns/GHSA-test-keyko-1" => (
            200,
            json!({
                "id": "GHSA-test-keyko-1",
                "summary": "\x1b[31mEvil ANSI\x1b[0m\x1b]2;pwn\x07\nLine2",
                "affected": [{
                    "package": {"ecosystem": "crates.io", "name": "keyko"},
                    "ranges": [{"events": [{"introduced": "0"}, {"fixed": "0.9.0"}]}]
                }],
                "references": [{
                    "type": "ADVISORY",
                    "url": "https://github.com/pokedotdev/keyko/security/advisories/GHSA-test-keyko-1"
                }]
            })
            .to_string(),
        ),
        _ => (404, "{}".into()),
    }
    }));
    let gh = current_github_mock(
        format!("v{}", env!("CARGO_PKG_VERSION")),
        detected_sops_tag(),
    );
    let env = [
        ("KEYKO_OSV_URL", osv.url.as_str()),
        ("KEYKO_GITHUB_URL", gh.url.as_str()),
    ];

    let human = repo.run_env(&["audit"], "", &env);
    assert!(!human.ok(), "{}", human.stdout);
    assert!(
        human.stdout.contains("GHSA-test-keyko-1"),
        "{}",
        human.stdout
    );
    assert!(human.stdout.contains("Evil ANSI Line2"), "{}", human.stdout);
    assert!(human.stdout.contains("0.9.0"), "{}", human.stdout);
    assert!(!human.stdout.contains('\x1b'), "{}", human.stdout);
    assert!(!human.stderr.contains('\x1b'), "{}", human.stderr);

    let json_run = repo.run_env(&["audit", "--json", "--no-cache"], "", &env);
    assert!(!json_run.ok(), "{}", json_run.stdout);
    let parsed: Value = serde_json::from_str(&json_run.stdout).unwrap();
    assert_eq!(parsed["ok"], false);
    assert_eq!(parsed["advisories"].as_array().unwrap().len(), 1);
    assert_eq!(parsed["advisories"][0]["id"], "GHSA-test-keyko-1");
    assert_eq!(parsed["advisories"][0]["upstream"], false);
    assert_eq!(parsed["advisories"][0]["severity"], "error");
    assert_eq!(parsed["advisories"][0]["summary"], "Evil ANSI Line2");

    // ignore_advisories must never silence keyko's own advisories.
    std::fs::write(
        repo.path("secrets/config.toml"),
        format!(
            "ignore_advisories = [\"GHSA-test-keyko-1\"]\n{}",
            repo.config("")
        ),
    )
    .unwrap();
    let still_fails = repo.run_env(&["audit", "--json"], "", &env);
    assert!(!still_fails.ok(), "{}", still_fails.stdout);
    let parsed: Value = serde_json::from_str(&still_fails.stdout).unwrap();
    assert_eq!(parsed["ok"], false);
    assert_eq!(parsed["advisories"][0]["ignored"], false);
    assert_eq!(parsed["advisories"][0]["severity"], "error");
    assert!(
        still_fails
            .stdout
            .contains("ignore_advisories cannot silence keyko advisory"),
        "{}",
        still_fails.stdout
    );
}

#[test]
fn audit_treats_upstream_advisory_as_warning_and_honors_ignore_advisories() {
    if !has_sops() {
        return;
    }
    let repo = Repo::new();
    repo.set("dev", "A", "1");
    let osv = serve(Box::new(|req: &Request| match req.path.as_str() {
        "/v1/querybatch" => {
            let body: Value = serde_json::from_str(&req.body).unwrap();
            let results: Vec<Value> = body["queries"]
                .as_array()
                .unwrap()
                .iter()
                .map(|q| {
                    let pkg = q["package"]["name"].as_str().unwrap();
                    if pkg.starts_with("github.com/getsops/sops") {
                        json!({"vulns": [{"id": "GHSA-jgf3-f6rg-8x3h"}]})
                    } else {
                        json!({})
                    }
                })
                .collect();
            (200, json!({"results": results}).to_string())
        }
        "/v1/vulns/GHSA-jgf3-f6rg-8x3h" => (
            200,
            json!({
                "id": "GHSA-jgf3-f6rg-8x3h",
                "aliases": ["CVE-2099-0001"],
                "summary": "Vault token exfiltration",
                "affected": [{
                    "package": {"ecosystem": "Go", "name": "github.com/getsops/sops/v3"},
                    "ranges": [{"events": [{"fixed": "3.14.0"}]}]
                }]
            })
            .to_string(),
        ),
        _ => (404, "{}".into()),
    }));
    let gh = current_github_mock(
        format!("v{}", env!("CARGO_PKG_VERSION")),
        detected_sops_tag(),
    );
    let env = [
        ("KEYKO_OSV_URL", osv.url.as_str()),
        ("KEYKO_GITHUB_URL", gh.url.as_str()),
    ];

    let warn_run = repo.run_env(&["audit"], "", &env);
    assert!(warn_run.ok(), "{}{}", warn_run.stdout, warn_run.stderr);
    assert!(
        warn_run.stdout.contains("[upstream]"),
        "{}",
        warn_run.stdout
    );
    assert!(
        warn_run.stdout.contains("GHSA-jgf3-f6rg-8x3h"),
        "{}",
        warn_run.stdout
    );
    assert!(
        warn_run.stdout.contains("1 warning(s)"),
        "{}",
        warn_run.stdout
    );
    assert!(!warn_run.stdout.contains("rotate"), "{}", warn_run.stdout);

    let strict_fail = repo.run_env(&["audit", "--strict"], "", &env);
    assert!(!strict_fail.ok(), "{}", strict_fail.stdout);

    std::fs::write(
        repo.path("secrets/config.toml"),
        format!(
            "ignore_advisories = [\"CVE-2099-0001\"]\n{}",
            repo.config("")
        ),
    )
    .unwrap();
    let ignored = repo.run_env(&["audit", "--strict", "--json"], "", &env);
    assert!(ignored.ok(), "{}{}", ignored.stdout, ignored.stderr);
    let parsed: Value = serde_json::from_str(&ignored.stdout).unwrap();
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["advisories"][0]["ignored"], true);
    assert_eq!(parsed["advisories"][0]["severity"], "info");
    assert_eq!(parsed["summary"]["warnings"], 0);
}

#[test]
fn audit_reports_outdated_versions_and_handles_github_404() {
    if !has_sops() {
        return;
    }
    let repo = Repo::new();
    repo.set("dev", "A", "1");
    let osv = clean_osv_mock();
    let gh_outdated = serve_with_headers(Box::new(|req: &Request| match req.path.as_str() {
        "/pokedotdev/keyko/releases/latest" => (
            302,
            vec![(
                "Location".into(),
                "https://github.com/pokedotdev/keyko/releases/tag/v99.0.0".into(),
            )],
            String::new(),
        ),
        _ => (404, Vec::new(), String::new()),
    }));
    let env = [
        ("KEYKO_OSV_URL", osv.url.as_str()),
        ("KEYKO_GITHUB_URL", gh_outdated.url.as_str()),
    ];

    let outdated = repo.run_env(&["audit"], "", &env);
    assert!(outdated.ok(), "{}{}", outdated.stdout, outdated.stderr);
    assert!(outdated.stdout.contains("99.0.0"), "{}", outdated.stdout);
    assert!(outdated.stdout.contains("outdated"), "{}", outdated.stdout);

    let strict_outdated = repo.run_env(&["audit", "--strict"], "", &env);
    assert!(!strict_outdated.ok(), "{}", strict_outdated.stdout);

    let gh_404 = serve_with_headers(Box::new(|_| (404, Vec::new(), String::new())));
    let env_404 = [
        ("KEYKO_OSV_URL", osv.url.as_str()),
        ("KEYKO_GITHUB_URL", gh_404.url.as_str()),
    ];
    let ok_404 = repo.run_env(&["audit", "--strict", "--no-cache"], "", &env_404);
    assert!(ok_404.ok(), "{}{}", ok_404.stdout, ok_404.stderr);
}

#[test]
fn audit_fails_on_osv_network_error_and_supports_offline_and_no_project() {
    if !has_sops() {
        return;
    }
    let repo = Repo::new();
    repo.set("dev", "A", "1");

    // Bind then drop so the port refuses connections deterministically.
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_url = format!("http://{}", closed.local_addr().unwrap());
    drop(closed);

    let gh = current_github_mock(
        format!("v{}", env!("CARGO_PKG_VERSION")),
        detected_sops_tag(),
    );
    let failed = repo.run_env(
        &["audit", "--json"],
        "",
        &[
            ("KEYKO_OSV_URL", dead_url.as_str()),
            ("KEYKO_GITHUB_URL", gh.url.as_str()),
        ],
    );
    assert!(!failed.ok(), "{}", failed.stdout);
    let parsed: Value = serde_json::from_str(&failed.stdout).unwrap();
    assert_eq!(parsed["ok"], false);
    assert!(parsed["summary"]["errors"].as_u64().unwrap() >= 1);

    let offline = repo.run(&["audit", "--offline"]);
    assert!(offline.ok(), "{}{}", offline.stdout, offline.stderr);
    assert!(offline.stdout.contains("[offline]"), "{}", offline.stdout);

    let outside = tempfile::tempdir().unwrap();
    let no_proj = repo.run_in(outside.path(), &["audit", "--offline", "--json"], "", &[]);
    assert!(no_proj.ok(), "{}{}", no_proj.stdout, no_proj.stderr);
    let parsed: Value = serde_json::from_str(&no_proj.stdout).unwrap();
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["offline"], true);
    assert!(
        parsed["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["message"]
                .as_str()
                .is_some_and(|m| m.contains("no secrets/config.toml found"))),
        "{}",
        no_proj.stdout
    );
}

#[test]
fn audit_checks_local_key_and_project_hygiene_without_prompting() {
    if !has_sops() {
        return;
    }
    let repo = Repo::new();
    repo.set("dev", "A", "1");

    // A: legacy personal key with 0644 permissions -> warnings, fails --strict.
    let legacy = legacy_key();
    let legacy_path = key_file(&repo, "legacy", &legacy);
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&legacy_path, std::fs::Permissions::from_mode(0o644)).unwrap();

    let warn_key = repo.run_env(
        &["audit", "--offline"],
        "",
        &[("KEYKO_KEY_FILE", legacy_path.as_str())],
    );
    assert!(warn_key.ok(), "{}{}", warn_key.stdout, warn_key.stderr);
    assert!(warn_key.stdout.contains("0644"), "{}", warn_key.stdout);
    assert!(
        warn_key.stdout.contains("legacy X25519"),
        "{}",
        warn_key.stdout
    );

    let strict_key = repo.run_env(
        &["audit", "--offline", "--strict"],
        "",
        &[("KEYKO_KEY_FILE", legacy_path.as_str())],
    );
    assert!(!strict_key.ok(), "{}", strict_key.stdout);

    // B: passphrase-locked PQ key without KEYKO_PASSPHRASE does not prompt and passes --strict.
    let pq = key();
    let pq_path = key_file(&repo, "pq", &pq);
    std::fs::set_permissions(&pq_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let lock = repo.run_env(
        &["keygen", "--lock"],
        "",
        &[
            ("KEYKO_KEY_FILE", pq_path.as_str()),
            ("KEYKO_PASSPHRASE", "test-passphrase"),
        ],
    );
    assert!(lock.ok(), "{}", lock.stderr);

    let locked_audit = repo.run_env(
        &["audit", "--offline", "--strict"],
        "",
        &[("KEYKO_KEY_FILE", pq_path.as_str())],
    );
    assert!(
        locked_audit.ok(),
        "{}{}",
        locked_audit.stdout,
        locked_audit.stderr
    );
    assert!(
        locked_audit.stdout.contains("passphrase-protected"),
        "{}",
        locked_audit.stdout
    );

    // C: stale max_age_days warns and fails --strict.
    std::fs::write(
        repo.path("secrets/config.toml"),
        format!("max_age_days = 90\n{}", repo.config("")),
    )
    .unwrap();
    let env_text = repo.read("secrets/dev.env");
    let stale_line = env_text
        .lines()
        .find(|l| l.starts_with("sops_lastmodified="))
        .unwrap()
        .to_string();
    std::fs::write(
        repo.path("secrets/dev.env"),
        env_text.replace(&stale_line, "sops_lastmodified=2020-01-01T00:00:00Z"),
    )
    .unwrap();
    let stale = repo.run(&["audit", "--offline"]);
    assert!(stale.ok(), "{}{}", stale.stdout, stale.stderr);
    assert!(
        stale.stdout.contains("max_age_days = 90"),
        "{}",
        stale.stdout
    );
    assert!(!repo.run(&["audit", "--offline", "--strict"]).ok());

    // D: unencrypted .env under secrets/ fails non-strict audit.
    std::fs::write(repo.path("secrets/leak.env"), "PLAIN=1\n").unwrap();
    let leak = repo.run(&["audit", "--offline"]);
    assert!(!leak.ok(), "{}", leak.stdout);
    assert!(
        leak.stdout.contains("is not encrypted with sops"),
        "{}",
        leak.stdout
    );
}

#[test]
fn audit_rejects_tampered_cached_sops_without_executing() {
    let repo = Repo::new();
    let cache_dir = repo.path(".cache");
    std::fs::create_dir_all(&cache_dir).unwrap();
    let fake_sops = cache_dir.join("sops-3.13.3");
    let marker = repo.path("pwned");
    std::fs::write(
        &fake_sops,
        format!(
            "#!/bin/sh\ntouch {}\necho 'sops 3.13.3'\n",
            marker.display()
        ),
    )
    .unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&fake_sops, std::fs::Permissions::from_mode(0o755)).unwrap();

    let empty_bin = repo.path("empty-bin");
    std::fs::create_dir_all(&empty_bin).unwrap();
    let r = repo.run_env(
        &["audit", "--offline"],
        "",
        &[("PATH", empty_bin.to_str().unwrap())],
    );
    assert!(!r.ok(), "{}{}", r.stdout, r.stderr);
    assert!(
        r.stdout.contains("pinned checksum"),
        "{}{}",
        r.stdout,
        r.stderr
    );
    assert!(!marker.exists(), "tampered cached sops executed");
}

#[test]
fn strips_passphrase_env_from_run_children() {
    if !has_sops() {
        return;
    }
    let alice = key();
    let repo = Repo::new();
    std::fs::write(repo.path("secrets/config.toml"), people_config(&alice)).unwrap();
    let alice_file = key_file(&repo, "alice", &alice);
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&alice_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let as_alice = [
        ("KEYKO_KEY_FILE", alice_file.as_str()),
        ("KEYKO_SERVER", "off"),
    ];
    repo.set_as("dev", "A", "secret_a", &as_alice);

    let mut with_pass = as_alice.to_vec();
    with_pass.push(("KEYKO_PASSPHRASE", "test-passphrase"));
    assert!(repo.run_env(&["keygen", "--lock"], "", &with_pass).ok());

    let out = repo.run_env(
        &[
            "run",
            "dev",
            "--",
            "sh",
            "-c",
            "printf '%s|%s|%s' \"${KEYKO_PASSPHRASE:-}\" \"${TIERKEY_PASSPHRASE:-}\" \"$A\"",
        ],
        "",
        &with_pass,
    );
    assert!(out.ok(), "{}", out.stderr);
    assert_eq!(out.stdout, "||secret_a");
}

#[test]
fn require_pq_blocks_writes_to_unrekeyed_files_with_legacy_recipients() {
    if !has_sops() {
        return;
    }
    let repo = Repo::new();
    let old_legacy = legacy_key();
    repo.held
        .lock()
        .unwrap()
        .insert("dev".into(), old_legacy.private.clone());
    let pq_dev = repo.levels["dev"].public.clone();
    let cfg = repo.read("secrets/config.toml");
    std::fs::write(
        repo.path("secrets/config.toml"),
        cfg.replace(&pq_dev, &old_legacy.public),
    )
    .unwrap();
    repo.set("dev", "A", "1");

    // Switch config to PQ + require_pq = true without rekeying secrets/dev.env.
    std::fs::write(
        repo.path("secrets/config.toml"),
        format!("require_pq = true\n{cfg}"),
    )
    .unwrap();
    repo.held.lock().unwrap().insert(
        "dev".into(),
        format!("{},{}", repo.levels["dev"].private, old_legacy.private),
    );

    let set = repo.run_env(&["set", "dev", "B"], "2", &[]);
    assert!(!set.ok());
    assert!(
        set.stderr.contains("require_pq = true")
            && set
                .stderr
                .contains("still encrypted for a legacy X25519 key"),
        "{}",
        set.stderr
    );

    let unset = repo.run(&["unset", "dev", "A"]);
    assert!(!unset.ok());
    assert!(
        unset.stderr.contains("require_pq = true")
            && unset
                .stderr
                .contains("still encrypted for a legacy X25519 key"),
        "{}",
        unset.stderr
    );
}

#[test]
fn wrong_passphrase_without_sidecar_reports_decryption_error() {
    if !has_sops() {
        return;
    }
    let alice = key();
    let repo = Repo::new();
    std::fs::write(repo.path("secrets/config.toml"), people_config(&alice)).unwrap();
    let alice_file = key_file(&repo, "alice", &alice);
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&alice_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let as_alice = [
        ("KEYKO_KEY_FILE", alice_file.as_str()),
        ("KEYKO_SERVER", "off"),
    ];
    repo.set_as("dev", "A", "1", &as_alice);

    let mut lock_env = as_alice.to_vec();
    lock_env.push(("KEYKO_PASSPHRASE", "good-pass"));
    assert!(repo.run_env(&["keygen", "--lock"], "", &lock_env).ok());
    std::fs::remove_file(format!("{alice_file}.pub")).unwrap();

    let wrong = repo.run_env(
        &["run", "dev", "--", "true"],
        "",
        &[
            ("KEYKO_KEY_FILE", alice_file.as_str()),
            ("KEYKO_SERVER", "off"),
            ("KEYKO_PASSPHRASE", "wrong-pass"),
        ],
    );
    assert!(!wrong.ok());
    assert!(
        !wrong.stderr.contains("and you have none") && !wrong.stderr.contains("holds no age key"),
        "{}",
        wrong.stderr
    );

    let fresh_dir = tempfile::tempdir().unwrap();
    let init = repo.run_in(
        fresh_dir.path(),
        &["init"],
        "",
        &[
            ("KEYKO_KEY_FILE", alice_file.as_str()),
            ("KEYKO_PASSPHRASE", "wrong-pass"),
        ],
    );
    assert!(!init.ok());
    assert!(
        !init.stderr.contains("holds no age key; move it away"),
        "{}",
        init.stderr
    );
}

#[test]
fn refuses_plain_http_dokploy_outside_loopback() {
    if !has_sops() {
        return;
    }
    let repo = Repo::new();
    repo.set("dev", "A", "1");
    let r = repo.run_env(
        &["check", "--remote"],
        "",
        &[
            ("DOKPLOY_URL", "http://dokploy.example.ts.net:3000"),
            ("DOKPLOY_API_KEY", "dummy"),
        ],
    );
    assert!(!r.ok());
    assert!(
        r.stderr.contains("refusing plain HTTP Dokploy"),
        "{}",
        r.stderr
    );
}

#[test]
fn audit_warns_on_permissive_break_glass_key_file() {
    if !has_sops() {
        return;
    }
    let repo = Repo::new();
    repo.set("dev", "A", "1");
    let bg_file = key_file(&repo, "break-glass", &repo.break_glass);
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&bg_file, std::fs::Permissions::from_mode(0o644)).unwrap();

    let r = repo.run_env(
        &["audit", "--offline", "--json"],
        "",
        &[("KEYKO_BREAK_GLASS_KEY_FILE", bg_file.as_str())],
    );
    assert!(r.ok(), "{}{}", r.stdout, r.stderr);
    let parsed: Value = serde_json::from_str(&r.stdout).unwrap();
    assert!(
        parsed["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["category"] == "break_glass_key"
                && f["severity"] == "warning"
                && f["message"].as_str().is_some_and(|m| m.contains("0644"))),
        "{}",
        r.stdout
    );
    assert!(
        !repo
            .run_env(
                &["audit", "--offline", "--strict"],
                "",
                &[("KEYKO_BREAK_GLASS_KEY_FILE", bg_file.as_str())],
            )
            .ok()
    );
}

#[test]
fn install_hook_works_in_subdirectory_and_keygen_rejects_conflicting_flags() {
    if !has_sops() {
        return;
    }
    let repo = Repo::new();
    let subdir = repo.path("apps/web");
    let sub_secrets = subdir.join("secrets");
    std::fs::create_dir_all(&sub_secrets).unwrap();
    std::fs::write(sub_secrets.join("config.toml"), repo.config("")).unwrap();
    // Remove root secrets/ so Project::find inside apps/web resolves to apps/web/secrets/.
    std::fs::remove_dir_all(repo.path("secrets")).unwrap();

    assert!(repo.run_in(&subdir, &["set", "dev", "A"], "1", &[]).ok());
    let install = repo.run_in(&subdir, &["install-hook"], "", &[]);
    assert!(install.ok(), "{}", install.stderr);
    let hook = std::fs::read_to_string(repo.path(".git/hooks/pre-commit")).unwrap();
    assert!(hook.contains("apps/web/secrets/"), "{hook}");
    assert!(hook.contains("cd apps/web"), "{hook}");

    let bin_dir = Path::new(env!("CARGO_BIN_EXE_keyko")).parent().unwrap();
    let path = std::env::join_paths(std::iter::once(bin_dir.to_path_buf()).chain(
        std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()),
    ))
    .unwrap();
    let run_git = |args: &[&str]| -> Run {
        Command::new("git")
            .args(args)
            .current_dir(&repo.root)
            .envs(GIT_ENV)
            .env("PATH", &path)
            .output()
            .unwrap()
            .into()
    };

    std::fs::write(sub_secrets.join("leak.env"), "SECRET=plain\n").unwrap();
    assert!(run_git(&["add", "apps/web/secrets"]).ok());
    let blocked = run_git(&["commit", "-q", "-m", "leak"]);
    assert!(!blocked.ok(), "{}", blocked.all());
    assert!(
        blocked.stderr.contains("is not encrypted with sops"),
        "{}",
        blocked.stderr
    );

    std::fs::remove_file(sub_secrets.join("leak.env")).unwrap();
    assert!(run_git(&["add", "-A", "apps/web/secrets"]).ok());
    let passed = run_git(&["commit", "-q", "-m", "ok"]);
    assert!(passed.ok(), "{}", passed.all());

    let conflict = repo.run(&["keygen", "--passphrase", "--deploy"]);
    assert!(!conflict.ok());
    assert!(
        conflict.stderr.contains("cannot be used with"),
        "{}",
        conflict.stderr
    );
}

#[test]
fn self_key_replacement_and_self_removal_rotate_data_keys() {
    if !has_sops() {
        return;
    }
    let line_with = |text: &str, prefix: &str| -> String {
        text.lines()
            .find(|l| l.starts_with(prefix))
            .map(str::to_string)
            .unwrap_or_default()
    };

    let repo = Repo::new();
    let alice = key();
    std::fs::write(repo.path("secrets/config.toml"), people_config(&alice)).unwrap();
    let alice_file = key_file(&repo, "alice", &alice);
    let as_alice = [
        ("KEYKO_KEY_FILE", alice_file.as_str()),
        ("KEYKO_SERVER", "off"),
    ];
    for (target, name, value) in [("dev", "A", "a"), ("production/api", "P", "p")] {
        let r = repo.run_env(&["set", target, name], value, &as_alice);
        assert!(r.ok(), "{}", r.stderr);
    }

    // 1. Replacing your own key rotates data keys while your old key still decrypts.
    let alice2 = key();
    let alice2_file = key_file(&repo, "alice2", &alice2);
    let as_alice2 = [
        ("KEYKO_KEY_FILE", alice2_file.as_str()),
        ("KEYKO_SERVER", "off"),
    ];
    let dev_before = repo.read("secrets/dev.env");
    let prod_before = repo.read("secrets/production/api.env");

    let replace = repo.run_env(&["people", "add", "alice", &alice2.public], "", &as_alice);
    assert!(replace.ok(), "{}{}", replace.stdout, replace.stderr);
    assert!(repo.run(&["check"]).ok());

    assert_eq!(repo.value("dev", "A", &as_alice2).stdout, "a");
    assert_eq!(repo.value("production/api", "P", &as_alice2).stdout, "p");
    assert!(!repo.value("dev", "A", &as_alice).ok());
    assert!(!repo.value("production/api", "P", &as_alice).ok());

    let recips = repo.run(&["recipients", "--full"]);
    assert!(recips.stdout.contains(&alice2.public), "{}", recips.stdout);
    assert!(!recips.stdout.contains(&alice.public), "{}", recips.stdout);

    let dev_after_replace = repo.read("secrets/dev.env");
    let prod_after_replace = repo.read("secrets/production/api.env");
    assert_ne!(
        line_with(&dev_before, "A="),
        line_with(&dev_after_replace, "A=")
    );
    assert_ne!(
        line_with(&dev_before, "sops_age__list_0__map_enc"),
        line_with(&dev_after_replace, "sops_age__list_0__map_enc")
    );
    assert_ne!(
        line_with(&prod_before, "P="),
        line_with(&prod_after_replace, "P=")
    );
    assert_ne!(
        line_with(&prod_before, "sops_age__list_0__map_enc"),
        line_with(&prod_after_replace, "sops_age__list_0__map_enc")
    );

    // 2. Removing yourself after handing off levels rotates data keys before dropping your key.
    let bob = key();
    let bob_file = key_file(&repo, "bob", &bob);
    let as_bob = [
        ("KEYKO_KEY_FILE", bob_file.as_str()),
        ("KEYKO_SERVER", "off"),
    ];
    let add_bob = repo.run_env(
        &[
            "people",
            "add",
            "bob",
            &bob.public,
            "--levels",
            "dev,production,preview",
        ],
        "",
        &as_alice2,
    );
    assert!(add_bob.ok(), "{}{}", add_bob.stdout, add_bob.stderr);

    let dev_before_remove = repo.read("secrets/dev.env");
    let prod_before_remove = repo.read("secrets/production/api.env");

    let remove_self = repo.run_env(&["people", "remove", "alice"], "", &as_alice2);
    assert!(
        remove_self.ok(),
        "{}{}",
        remove_self.stdout,
        remove_self.stderr
    );
    assert!(repo.run(&["check"]).ok());

    assert_eq!(repo.value("dev", "A", &as_bob).stdout, "a");
    assert_eq!(repo.value("production/api", "P", &as_bob).stdout, "p");
    assert!(!repo.value("dev", "A", &as_alice2).ok());
    assert!(!repo.value("production/api", "P", &as_alice2).ok());

    let recips = repo.run(&["recipients", "--full"]);
    assert!(recips.stdout.contains(&bob.public), "{}", recips.stdout);
    assert!(!recips.stdout.contains(&alice2.public), "{}", recips.stdout);

    let dev_after_remove = repo.read("secrets/dev.env");
    let prod_after_remove = repo.read("secrets/production/api.env");
    assert_ne!(
        line_with(&dev_before_remove, "A="),
        line_with(&dev_after_remove, "A=")
    );
    assert_ne!(
        line_with(&dev_before_remove, "sops_age__list_0__map_enc"),
        line_with(&dev_after_remove, "sops_age__list_0__map_enc")
    );
    assert_ne!(
        line_with(&prod_before_remove, "P="),
        line_with(&prod_after_remove, "P=")
    );
    assert_ne!(
        line_with(&prod_before_remove, "sops_age__list_0__map_enc"),
        line_with(&prod_after_remove, "sops_age__list_0__map_enc")
    );
}

#[test]
fn multi_agent_detection_and_configurable_policy() {
    if !has_sops() {
        return;
    }
    let repo = Repo::new();
    repo.set("dev", "A", "dev-val");
    repo.set("production/api", "P", "prod-val");

    // Standard agent env vars all trigger agent mode; "0" and "false" do not.
    for var in [
        "AI_AGENT",
        "CODEX_CI",
        "OPENCODE",
        "KEYKO_AGENT",
        "CURSOR_AGENT",
    ] {
        let env = [(var, "1")];
        assert_eq!(repo.value("dev", "A", &env).stdout, "dev-val", "{var}");
        let blocked = repo.value("production/api", "P", &env);
        assert!(!blocked.ok(), "{var} should block production");
        assert!(
            blocked
                .stderr
                .contains("agents can only open dev-level files"),
            "{var}: {}",
            blocked.stderr
        );
    }
    assert_eq!(
        repo.value("production/api", "P", &[("AI_AGENT", "0")])
            .stdout,
        "prod-val"
    );
    assert_eq!(
        repo.value("production/api", "P", &[("KEYKO_AGENT", "false")])
            .stdout,
        "prod-val"
    );

    // Default policy blocks install-hook and sync even when levels would allow it.
    let agent = [("AI_AGENT", "1")];
    assert!(
        !repo.run_env(&["install-hook"], "", &agent).ok(),
        "default policy should block install-hook"
    );
    let sync_denied = repo.run_env(&["sync", "production/api"], "", &agent);
    assert!(!sync_denied.ok());
    assert!(
        sync_denied
            .stderr
            .contains("agents cannot sync secrets to Dokploy"),
        "{}",
        sync_denied.stderr
    );

    // Relax [agents] policy: allow production, hooks, and break-glass, while keeping edit/rotate blocked.
    let base_config = repo.read("secrets/config.toml");
    let relaxed = format!(
        "{base_config}\n[agents]\nlevels = [\"dev\", \"production\"]\nallow = [\"hooks\"]\nallow_break_glass = true\n"
    );
    std::fs::write(repo.path("secrets/config.toml"), &relaxed).unwrap();

    assert_eq!(repo.value("production/api", "P", &agent).stdout, "prod-val");

    let hook = repo.run_env(&["install-hook"], "", &agent);
    assert!(hook.ok(), "{}{}", hook.stdout, hook.stderr);

    // Break-glass key now works when allow_break_glass = true.
    let bg = repo.path(".age/bg.txt");
    std::fs::create_dir_all(bg.parent().unwrap()).unwrap();
    std::fs::write(&bg, &repo.break_glass.private).unwrap();
    let bg_agent = [
        ("AI_AGENT", "1"),
        ("KEYKO_BREAK_GLASS_KEY_FILE", bg.to_str().unwrap()),
        ("KEYKO_SERVER", "off"),
    ];
    assert_eq!(
        repo.value("production/api", "P", &bg_agent).stdout,
        "prod-val"
    );

    // Capabilities not listed in `allow` remain blocked, and personal key upgrade stays blocked.
    let edit_denied = repo.run_env(&["edit", "dev"], "", &agent);
    assert!(!edit_denied.ok());
    assert!(
        edit_denied
            .stderr
            .contains("agents cannot open decrypted files"),
        "{}",
        edit_denied.stderr
    );
    let upgrade_denied = repo.run_env(&["keygen", "--upgrade"], "", &agent);
    assert!(!upgrade_denied.ok());
    assert!(
        upgrade_denied
            .stderr
            .contains("agents cannot upgrade personal keys"),
        "{}",
        upgrade_denied.stderr
    );

    // Wildcard levels = ["*"] opens everything and updates whoami notice.
    let wildcard = format!("{base_config}\n[agents]\nlevels = [\"*\"]\n");
    std::fs::write(repo.path("secrets/config.toml"), &wildcard).unwrap();
    let who = repo.run_env(&["whoami"], "", &agent);
    assert!(who.ok(), "{}", who.stderr);
    assert!(
        who.stdout
            .contains("(in agent mode keyko only requests: all levels)"),
        "{}",
        who.stdout
    );
}

#[test]
fn key_cmd_auto_caches_public_key_and_agent_key_file_avoids_prompts() {
    if !has_sops() {
        return;
    }
    use std::os::unix::fs::PermissionsExt;

    let repo = Repo::new();
    let alice = key();
    let agent_key = key();

    // Project with personal keys: alice has dev + production, agent-bot has dev only.
    std::fs::write(
        repo.path("secrets/config.toml"),
        format!(
            "project = \"app\"\n\
             require_pq = true\n\
             break_glass = [\"{}\"]\n\
             [people]\n\
             alice = {{ key = \"{}\", levels = [\"dev\", \"production\"] }}\n\
             agent-bot = {{ key = \"{}\", levels = [\"dev\"] }}\n\
             [[files]]\n\
             path = \"dev.env\"\n\
             level = \"dev\"\n\
             [[files]]\n\
             path = \"production/*\"\n\
             level = \"production\"\n\
             [[branches]]\n\
             branch = \"main\"\n\
             env = \"production\"\n\
             [[branches]]\n\
             branch = \"*\"\n\
             env = \"dev\"\n",
            repo.break_glass.public, alice.public, agent_key.public
        ),
    )
    .unwrap();
    let bg_file = repo.path(".age/bg.txt");
    std::fs::create_dir_all(bg_file.parent().unwrap()).unwrap();
    std::fs::write(&bg_file, &repo.break_glass.private).unwrap();
    let setup_env = [
        ("KEYKO_SERVER", "off"),
        ("KEYKO_BREAK_GLASS_KEY_FILE", bg_file.to_str().unwrap()),
    ];
    assert!(repo.run_env(&["rekey"], "", &setup_env).ok());
    repo.set_as("dev", "D", "dev-secret", &setup_env);
    repo.set_as("production/api", "P", "prod-secret", &setup_env);

    let xdg = tempfile::tempdir().unwrap();
    let keyko_cfg_dir = xdg.path().join("keyko");
    std::fs::create_dir_all(&keyko_cfg_dir).unwrap();

    // Fake secret-manager command that counts how many times it is invoked and prints alice's key.
    let counter_file = xdg.path().join("cmd-count");
    let helper_script = xdg.path().join("fetch-key.sh");
    std::fs::write(
        &helper_script,
        format!(
            "#!/bin/sh\necho x >> {}\nprintf '%s\\n' '{}'\n",
            counter_file.display(),
            alice.private
        ),
    )
    .unwrap();
    std::fs::set_permissions(&helper_script, std::fs::Permissions::from_mode(0o700)).unwrap();

    let count_calls = || {
        std::fs::read_to_string(&counter_file)
            .map(|s| s.lines().count())
            .unwrap_or(0)
    };

    // Configure key_cmd in ~/.config/keyko/config.toml (mode 0600).
    let user_cfg_path = keyko_cfg_dir.join("config.toml");
    std::fs::write(
        &user_cfg_path,
        format!("key_cmd = [\"{}\"]\n", helper_script.display()),
    )
    .unwrap();
    std::fs::set_permissions(&user_cfg_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let xdg_env = [
        ("XDG_CONFIG_HOME", xdg.path().to_str().unwrap()),
        ("KEYKO_KEY_FILE", ""),
        ("KEYKO_SERVER", "off"),
    ];

    // 1. First `whoami` invokes key_cmd once and populates key_cmd.pub cache.
    let who1 = repo.run_env(&["whoami"], "", &xdg_env);
    assert!(who1.ok(), "{}", who1.stderr);
    assert!(who1.stdout.contains("person: alice"), "{}", who1.stdout);
    assert_eq!(count_calls(), 1);
    assert!(keyko_cfg_dir.join("key_cmd.pub").is_file());

    // 2. Subsequent `whoami`, `people`, and `audit --offline` hit the cache and do NOT run key_cmd.
    let who2 = repo.run_env(&["whoami"], "", &xdg_env);
    assert!(who2.ok(), "{}", who2.stderr);
    assert!(who2.stdout.contains("person: alice"), "{}", who2.stdout);
    let ppl = repo.run_env(&["people"], "", &xdg_env);
    assert!(ppl.ok(), "{}", ppl.stderr);
    assert!(ppl.stdout.contains("alice"), "{}", ppl.stdout);
    let aud = repo.run_env(&["audit", "--offline", "--json"], "", &xdg_env);
    assert!(aud.ok(), "{}{}", aud.stdout, aud.stderr);
    assert!(aud.stdout.contains("managed by key_cmd"), "{}", aud.stdout);
    assert_eq!(
        count_calls(),
        1,
        "cached public key must prevent extra key_cmd calls"
    );

    // 3. Human decrypt runs key_cmd and opens production/api.
    assert_eq!(
        repo.value("production/api", "P", &xdg_env).stdout,
        "prod-secret"
    );
    assert_eq!(count_calls(), 2);

    // 4. keygen --upgrade refuses when key_cmd is active.
    let upg = repo.run_env(&["keygen", "--upgrade"], "", &xdg_env);
    assert!(!upg.ok());
    assert!(upg.stderr.contains("managed by key_cmd"), "{}", upg.stderr);

    // 5. Agent without agent_key_file can run `whoami` via cache, but is blocked from invoking key_cmd to decrypt.
    let agent_env = [
        ("XDG_CONFIG_HOME", xdg.path().to_str().unwrap()),
        ("KEYKO_KEY_FILE", ""),
        ("KEYKO_SERVER", "off"),
        ("AI_AGENT", "1"),
    ];
    let agent_who = repo.run_env(&["whoami"], "", &agent_env);
    assert!(agent_who.ok(), "{}", agent_who.stderr);
    assert!(
        agent_who.stdout.contains("person: alice"),
        "{}",
        agent_who.stdout
    );
    assert_eq!(count_calls(), 2);

    let agent_dev_blocked = repo.value("dev", "D", &agent_env);
    assert!(!agent_dev_blocked.ok());
    assert!(
        agent_dev_blocked
            .stderr
            .contains("agents cannot invoke it by default"),
        "{}",
        agent_dev_blocked.stderr
    );
    assert_eq!(count_calls(), 2);

    // 6. Configuring `agent_key_file` lets the agent open `dev` with zero key_cmd invocations,
    //    while remaining cryptographically unable to open `production`.
    let agent_file = keyko_cfg_dir.join("agent-key.txt");
    std::fs::write(&agent_file, format!("{}\n", agent_key.private)).unwrap();
    std::fs::set_permissions(&agent_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(
        &user_cfg_path,
        format!(
            "key_cmd = [\"{}\"]\nagent_key_file = \"{}\"\n",
            helper_script.display(),
            agent_file.display()
        ),
    )
    .unwrap();

    let agent_who2 = repo.run_env(&["whoami"], "", &agent_env);
    assert!(agent_who2.ok(), "{}", agent_who2.stderr);
    assert!(
        agent_who2.stdout.contains("person: agent-bot"),
        "{}",
        agent_who2.stdout
    );
    assert_eq!(repo.value("dev", "D", &agent_env).stdout, "dev-secret");
    assert_eq!(count_calls(), 2, "agent_key_file must never invoke key_cmd");

    let agent_prod = repo.value("production/api", "P", &agent_env);
    assert!(!agent_prod.ok());
    assert_eq!(count_calls(), 2);

    // 7. Human still uses key_cmd (not agent_key_file) to open production/api.
    assert_eq!(
        repo.value("production/api", "P", &xdg_env).stdout,
        "prod-secret"
    );
    assert_eq!(count_calls(), 3);

    // 8. Missing agent_key_file reports the configured agent_key_file path in `whoami`.
    let missing_agent = keyko_cfg_dir.join("missing-agent-key.txt");
    let missing_agent_env = [
        ("XDG_CONFIG_HOME", xdg.path().to_str().unwrap()),
        ("KEYKO_KEY_FILE", ""),
        ("KEYKO_SERVER", "off"),
        ("AI_AGENT", "1"),
        ("KEYKO_AGENT_KEY_FILE", missing_agent.to_str().unwrap()),
    ];
    let missing_who = repo.run_env(&["whoami"], "", &missing_agent_env);
    assert!(!missing_who.ok());
    assert!(
        missing_who
            .stderr
            .contains(&missing_agent.display().to_string()),
        "{}",
        missing_who.stderr
    );
}

/// A project of alice's with `.env` files of its own, and the environment that makes her the user.
fn import_repo() -> (Repo, String) {
    let repo = Repo::new();
    let alice = key();
    std::fs::write(repo.path("secrets/config.toml"), people_config(&alice)).unwrap();
    let file = key_file(&repo, "alice", &alice);
    std::fs::create_dir_all(repo.path("apps/api")).unwrap();
    std::fs::create_dir_all(repo.path("node_modules/x")).unwrap();
    std::fs::write(repo.path(".gitignore"), ".env\n").unwrap();
    std::fs::write(
        repo.path(".env"),
        "# local\nDATABASE_URL=postgres://v-local\nexport STRIPE_KEY='sk_live_v-shared'\nOLD_TOKEN=v-old\nBLANK=\nURL=http://v-host:$PORT/x\nPORT=3000\n",
    )
    .unwrap();
    std::fs::write(
        repo.path("apps/api/.env.production"),
        "DB=postgres://v-prod\nSTRIPE_KEY=sk_live_v-shared\nPEM=\"-----v-begin\nv-body=\n-----end\"\n",
    )
    .unwrap();
    std::fs::write(repo.path(".env.example"), "DATABASE_URL=\n").unwrap();
    std::fs::write(repo.path("node_modules/x/.env"), "NOT=mine\n").unwrap();
    git(&repo.root, &["add", "apps", ".gitignore", ".env.example"]);
    let mut commit = Command::new("git");
    commit
        .arg("-C")
        .arg(&repo.root)
        .args(["commit", "-qm", "x"])
        .envs(GIT_ENV);
    assert!(commit.status().unwrap().success());
    (repo, file)
}

const PLAN: &str = r#"
[[import]]
from = ".env"
to = "dev"
skip = ["OLD_TOKEN"]
expand = ["URL"]

[[import]]
from = "apps/api/.env.production"
to = "production/api"
rename = { DB = "DATABASE_URL" }
literal = ["PEM"]
"#;

#[test]
fn imports_env_files_with_a_plan_and_never_shows_values() {
    if !has_sops() {
        return;
    }
    let (repo, file) = import_repo();
    let alice = [("KEYKO_KEY_FILE", file.as_str()), ("KEYKO_SERVER", "off")];
    let agent = [alice[0], alice[1], ("KEYKO_AGENT", "1")];
    let quiet = |r: &Run| {
        for secret in ["v-", "sk_live", "postgres:"] {
            assert!(!r.all().contains(secret), "shows a value: {}", r.all());
        }
    };

    // An agent sees what there is, by name.
    let r = repo.run_env(&["import", "--scan", "--json"], "", &agent);
    assert!(r.ok(), "{}", r.all());
    quiet(&r);
    let data = json_of(&r)["data"].clone();
    let files = data["files"].as_array().unwrap();
    let paths: Vec<&str> = files.iter().map(|f| f["path"].as_str().unwrap()).collect();
    assert_eq!(paths, [".env", ".env.example", "apps/api/.env.production"]);
    assert_eq!(files[0]["git"], "ignored");
    assert_eq!(files[2]["git"], "committed");
    assert_eq!(files[1]["example"], true);
    let var = |file: usize, name: &str| {
        let vars = files[file]["variables"].as_array().unwrap();
        vars.iter().find(|v| v["name"] == name).unwrap().clone()
    };
    assert_eq!(var(0, "STRIPE_KEY")["looks_live"], true);
    assert_eq!(var(0, "BLANK")["empty"], true);
    assert!(var(0, "URL")["unclear"].as_str().unwrap().contains('$'));
    assert_eq!(var(0, "PORT")["unclear"], Value::Null);
    assert_eq!(data["same_value"].as_array().unwrap().len(), 1);
    let r = repo.run_env(&["import", "--scan"], "", &alice);
    quiet(&r);
    assert!(
        r.stdout.contains("same value: STRIPE_KEY in .env"),
        "{}",
        r.stdout
    );

    // A dry run writes nothing. Applying is up to the user, with a command that works as given.
    let r = repo.run_env(&["import", "--plan", "--dry-run"], PLAN, &agent);
    assert!(r.ok(), "{}", r.all());
    quiet(&r);
    assert!(!repo.path("secrets/dev.env").exists());
    let r = repo.run_env(&["import", "--plan", "--yes", "--json"], PLAN, &agent);
    assert!(!r.ok() && !repo.path("secrets/dev.env").exists());
    quiet(&r);
    let error = json_of(&r)["error"].clone();
    assert_eq!(error["code"], "AGENT_REFUSED");
    let action = error["action"].as_str().unwrap();
    assert!(
        action.starts_with("keyko import --plan <<'PLAN'\n"),
        "{action}"
    );
    let bin = env!("CARGO_BIN_EXE_keyko");
    let script = action.replacen(
        "keyko import --plan",
        &format!("{bin} import --plan --yes"),
        1,
    );
    let mut sh = repo.command(&[], &alice);
    let env: Vec<_> = sh
        .get_envs()
        .map(|(k, v)| (k.to_owned(), v.map(ToOwned::to_owned)))
        .collect();
    sh = Command::new("sh");
    sh.arg("-c").arg(&script).current_dir(&repo.root);
    for (k, v) in env {
        match v {
            Some(v) => sh.env(k, v),
            None => sh.env_remove(k),
        };
    }
    let r = Run::from(sh.output().unwrap());
    assert!(r.ok(), "{}", r.all());
    quiet(&r);
    for text in [
        "DATABASE_URL (from DB)",
        "skipped   OLD_TOKEN",
        "empty     BLANK",
        "line breaks become \\n in PEM",
        "apps/api/.env.production was committed to git",
        "imported 7 values, and checked that they open",
        "not imported: OLD_TOKEN in .env; before deleting",
        "rm .env apps/api/.env.production",
    ] {
        assert!(r.stderr.contains(text), "{text}: {}", r.stderr);
    }

    for (target, name, value) in [
        ("dev", "DATABASE_URL", "postgres://v-local"),
        ("dev", "STRIPE_KEY", "sk_live_v-shared"),
        ("dev", "URL", "http://v-host:3000/x"),
        ("production/api", "DATABASE_URL", "postgres://v-prod"),
        ("production/api", "PEM", "-----v-begin\\nv-body=\\n-----end"),
    ] {
        let r = repo.run_env(&["run", target, "--", "printenv", name], "", &alice);
        assert_eq!(
            r.stdout,
            format!("{value}\n"),
            "{target} {name}: {}",
            r.stderr
        );
    }
    assert!(repo.path(".env").exists(), "the .env files stay");
    let r = repo.run_env(&["check"], "", &alice);
    assert!(r.ok(), "{}", r.all());

    // Again: nothing to do, and an agent cannot compare a level it may not open.
    let r = repo.run_env(&["import", "--plan"], PLAN, &alice);
    assert!(
        r.ok() && r.stderr.contains("nothing to import"),
        "{}",
        r.all()
    );
    let r = repo.run_env(&["import", "--plan", "--dry-run", "--json"], PLAN, &agent);
    let changes: BTreeSet<String> = json_of(&r)["data"]["targets"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|t| t["variables"].as_array().unwrap().clone())
        .map(|v| v["change"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(changes, BTreeSet::from(["present".into(), "same".into()]));
}

#[test]
fn agents_import_after_asking_the_user() {
    if !has_sops() {
        return;
    }
    let (repo, file) = import_repo();
    let me = [("KEYKO_KEY_FILE", file.as_str()), ("KEYKO_SERVER", "off")];
    let quiet = |v: &Value| {
        for secret in ["v-", "sk_live", "postgres:"] {
            assert!(!v.to_string().contains(secret), "shows a value: {v}");
        }
    };
    let args = json!({ "plan": [
        { "from": ".env", "to": "dev", "skip": ["OLD_TOKEN"], "expand": ["URL"] },
        {
            "from": "apps/api/.env.production", "to": "production/api",
            "rename": { "DB": "DATABASE_URL" }, "literal": ["PEM"],
        },
    ]});
    let mut agent = Agent::connect(&repo, "claude-code", QUESTIONS, &me);

    // Looking and checking ask nothing, and every mistake comes back by name.
    let (ok, v) = agent.call("scan_env_files", json!({}), &decline());
    assert!(ok && v["files"].as_array().unwrap().len() == 3, "{v}");
    quiet(&v);
    let bad = json!({ "plan": [{ "from": ".env", "to": "dev" }] });
    let (_, v) = agent.call("import", bad, &accept());
    assert_eq!(v["code"], "VALUE_UNCLEAR", "{v}");
    quiet(&v);
    for bad in [
        json!({ "plan": [] }),
        json!({}),
        json!({ "plan": [{ "from": ".env" }] }),
    ] {
        let (_, v) = agent.call("import", bad, &accept());
        assert_eq!(v["code"], "PLAN_INVALID", "{v}");
    }
    let outside_file = tempfile::NamedTempFile::new().unwrap();
    let outside = json!({ "plan": [{ "from": outside_file.path(), "to": "dev" }] });
    let (_, v) = agent.call("import", outside, &accept());
    assert_eq!(v["code"], "SOURCE_INVALID", "{v}");
    let (ok, v) = agent.call("check_import", args.clone(), &decline());
    let moves = ".env -> dev (4), apps/api/.env.production -> production/api (3)";
    let notes = "Nothing is replaced. Left out: OLD_TOKEN in .env.";
    assert!(ok && v["applied"] == false, "{v}");
    assert_eq!(
        v["summary"],
        format!("Would import 7 values: {moves}. {notes}")
    );
    quiet(&v);
    assert!(agent.asked().is_empty());

    // The question says where everything goes. A no changes nothing.
    let (_, v) = agent.call("import", args.clone(), &decline());
    assert_eq!(v["code"], "APPROVAL_DENIED", "{v}");
    let question = format!("Import 7 values into the secrets of demo?\n{moves}\n{notes}");
    assert_eq!(agent.asked(), [question]);
    assert!(!repo.path("secrets/dev.env").exists());

    // Agents that cannot ask get the command for the user.
    let mut plain = Agent::connect(&repo, "plain", "{}", &me);
    let (_, v) = plain.call("import", args.clone(), &accept());
    assert_eq!(v["code"], "AGENT_REFUSED", "{v}");
    let action = v["action"].as_str().unwrap();
    assert!(
        action.starts_with("keyko import --plan <<'PLAN'\n"),
        "{action}"
    );
    assert!(!repo.path("secrets/dev.env").exists());

    let (ok, v) = agent.call("import", args.clone(), &accept());
    assert!(ok && v["applied"] == true && v["verified"] == true, "{v}");
    assert_eq!(v["summary"], format!("Imported 7 values: {moves}. {notes}"));
    let next = v["next"].to_string();
    assert!(
        next.contains("rotate them") && next.contains("rm .env apps/api/.env.production"),
        "{v}"
    );
    quiet(&v);
    assert_eq!(agent.asked().len(), 1);
    let url = repo.value("production/api", "DATABASE_URL", &me).stdout;
    assert_eq!(url, "postgres://v-prod");

    // That yes was for that import only.
    let (_, v) = agent.call("run", show_a("production/api"), &decline());
    assert_eq!(v["code"], "APPROVAL_DENIED", "{v}");
    agent.asked();

    // Values already there stay, unless the plan names them and the user sees it. Nothing to
    // write asks nothing.
    std::fs::write(repo.path("b.env"), "DATABASE_URL=v-other\n").unwrap();
    let mut b = json!({ "plan": [{ "from": "b.env", "to": "production/api" }] });
    let (ok, v) = agent.call("import", b.clone(), &decline());
    assert!(ok && v["applied"] == false, "{v}");
    assert!(agent.asked().is_empty());
    b["plan"][0]["overwrite"] = json!(["DATABASE_URL"]);
    let (ok, v) = agent.call("import", b, &accept());
    assert!(ok, "{v}");
    let asked = agent.asked();
    assert!(
        asked[0].ends_with("\nReplaces DATABASE_URL in production/api."),
        "{asked:?}"
    );
    let url = repo.value("production/api", "DATABASE_URL", &me).stdout;
    assert_eq!(url, "v-other");

    // The yes was for what the question said: nothing is written when that changed.
    std::fs::write(repo.path("b.env"), "RACE=v-mine\n").unwrap();
    let race = json!({ "plan": [
        { "from": "b.env", "to": "production/api", "overwrite": ["RACE"] },
    ]});
    repo.set_as("production/api", "RACE", "v-theirs", &me);
    let (api, theirs) = (
        repo.path("secrets/production/api.env"),
        repo.read("secrets/production/api.env"),
    );
    assert!(
        repo.run_env(&["unset", "production/api", "RACE"], "", &me)
            .ok()
    );
    let late = theirs.clone();
    agent.meanwhile = Some(Box::new(move || std::fs::write(api, late).unwrap()));
    let (_, v) = agent.call("import", race, &accept());
    assert_eq!(v["code"], "TARGET_CHANGED", "{v}");
    assert!(agent.asked()[0].ends_with("\nNothing is replaced."));
    assert_eq!(repo.read("secrets/production/api.env"), theirs);

    // Another value in secrets/ is kept, and the one in the file is not to be deleted blindly.
    std::fs::write(repo.path("b.env"), "RACE=v-mine\nMORE=v-more\n").unwrap();
    let kept = json!({ "plan": [{ "from": "./b.env", "to": "production/api" }] });
    let (ok, v) = agent.call("import", kept, &accept());
    assert!(ok, "{v}");
    let summary = v["summary"].as_str().unwrap();
    assert!(
        summary.contains(" b.env -> ") && summary.contains("another value: RACE in production/api"),
        "{v}"
    );
    let next = v["next"].to_string();
    assert!(next.contains("not imported: RACE in b.env (secrets/ keeps another value); before"));

    // Antigravity asked with its own card before calling.
    std::fs::write(repo.path("b.env"), "LATE=v-late\n").unwrap();
    let mut other = Agent::connect(&repo, "antigravity-client", QUESTIONS, &me);
    let late = json!({ "plan": [{ "from": "b.env", "to": "production/api" }] });
    let (ok, v) = other.call("import", late, &decline());
    assert!(ok && v["applied"] == true, "{v}");
    assert!(other.asked().is_empty());
    let (_, v) = other.call("run", show_a("production/api"), &accept());
    assert_eq!(v["code"], "APPROVAL_REQUIRED", "{v}");
}

#[test]
fn import_stops_instead_of_guessing_losing_or_replacing() {
    if !has_sops() {
        return;
    }
    let (repo, file) = import_repo();
    let alice = [("KEYKO_KEY_FILE", file.as_str()), ("KEYKO_SERVER", "off")];
    let refused = |args: &[&str], input: &str, code: &str, texts: &[&str]| {
        let mut args = args.to_vec();
        args.extend(["--yes", "--json"]);
        let r = repo.run_env(&args, input, &alice);
        let v = json_of(&r);
        assert_eq!(v["error"]["code"], code, "{}", r.all());
        let message = v["error"]["message"].as_str().unwrap();
        for text in texts {
            assert!(message.contains(text), "{text}: {message}");
        }
        assert!(!r.all().contains("v-"), "shows a value: {}", r.all());
        assert!(!repo.path("secrets/dev.env").exists());
    };

    refused(
        &["import", ".env", "--to", "dev"],
        "",
        "VALUE_UNCLEAR",
        &["URL (.env:6)"],
    );
    // Every problem at once.
    refused(
        &["import", "--plan"],
        "[[import]]\nfrom = \".env\"\nto = \"dev\"\nonly = [\"PORT\", \"NOPE\"]\nskip = [\"URL\"]\n",
        "PLAN_INVALID",
        &[
            "only names NOPE",
            "DATABASE_URL in .env is not imported anywhere",
            "OLD_TOKEN",
        ],
    );
    refused(
        &["import", "--plan"],
        &format!(
            "{PLAN}\n[[import]]\nfrom = \"apps/api/.env.production\"\nto = \"dev\"\nonly = [\"DB\"]\nrename = {{ DB = \"DATABASE_URL\" }}\n"
        ),
        "PLAN_INVALID",
        &["DATABASE_URL has different values in .env and apps/api/.env.production"],
    );
    // A .env file piped as a plan by mistake.
    refused(
        &["import", "--plan"],
        &repo.read(".env"),
        "PLAN_INVALID",
        &["at line"],
    );
    let outside_file = tempfile::NamedTempFile::new().unwrap();
    refused(
        &[
            "import",
            outside_file.path().to_str().unwrap(),
            "--to",
            "dev",
        ],
        "",
        "SOURCE_INVALID",
        &["pipe it"],
    );
    std::fs::write(repo.path("bad.env"), "A=1\nv-loose-line\n").unwrap();
    refused(
        &["import", "bad.env", "--to", "dev"],
        "",
        "SOURCE_INVALID",
        &["bad.env:2"],
    );

    // Links: the real file is named, and a link in secrets/ would hide the level.
    let link = std::os::unix::fs::symlink::<&str, PathBuf>;
    link("apps/api/.env.production", repo.path(".env.development")).unwrap();
    let args = ["import", ".env.development", "--to", "dev", "--dry-run"];
    let r = repo.run_env(&[&args[..], &["--literal", "PEM"]].concat(), "", &alice);
    assert!(
        r.ok()
            && r.stderr
                .contains("apps/api/.env.production -> secrets/dev.env"),
        "{}",
        r.all()
    );
    link("production", repo.path("secrets/x")).unwrap();
    std::fs::write(repo.path("one.env"), "ONE=v-one\n").unwrap();
    refused(
        &["import", "one.env", "--to", "x/web"],
        "",
        "INVALID_TARGET",
        &["symbolic link"],
    );
    std::fs::remove_file(repo.path("secrets/x")).unwrap();

    // From stdin, and existing values stay unless they are named.
    repo.set_as("dev", "PORT", "4000", &alice);
    repo.set_as("dev", "ONLY_HERE", "v-here", &alice);
    let from_stdin = ["import", "-", "--to", "dev", "--yes"];
    let r = repo.run_env(&from_stdin, "PORT=3000\nNEW=v-new\n", &alice);
    assert!(r.ok() && r.stderr.contains("kept      PORT"), "{}", r.all());
    assert!(!r.stderr.contains("rm "), "{}", r.stderr);
    assert_eq!(repo.value("dev", "PORT", &alice).stdout, "4000");
    assert_eq!(repo.value("dev", "NEW", &alice).stdout, "v-new");
    std::fs::write(repo.path("one.env"), "PORT=3000\n").unwrap();
    let r = repo.run_env(&["import", "one.env", "--to", "dev", "--yes"], "", &alice);
    assert!(
        r.ok() && r.stderr.contains("not imported: PORT in one.env"),
        "{}",
        r.all()
    );
    let mut args = from_stdin.to_vec();
    args.extend(["--overwrite", "PORT"]);
    let r = repo.run_env(&args, "PORT=3000\n", &alice);
    assert!(r.ok() && r.stderr.contains("replaced  PORT"), "{}", r.all());
    assert_eq!(repo.value("dev", "PORT", &alice).stdout, "3000");
    assert_eq!(repo.value("dev", "ONLY_HERE", &alice).stdout, "v-here");

    // All or nothing: production cannot be written, so dev does not change either.
    let before = repo.read("secrets/dev.env");
    std::fs::write(repo.path("secrets/production"), "in the way").unwrap();
    let plan = "[[import]]\nfrom = \"a.env\"\nto = \"dev\"\n[[import]]\nfrom = \"a.env\"\nto = \"production/api\"\n";
    std::fs::write(repo.path("a.env"), "LATE=v-late\n").unwrap();
    let r = repo.run_env(&["import", "--plan", "--yes"], plan, &alice);
    assert!(
        !r.ok() && r.stderr.contains("nothing was imported"),
        "{}",
        r.all()
    );
    assert_eq!(repo.read("secrets/dev.env"), before);
}
