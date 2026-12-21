//! `keyko audit`: queries OSV.dev and GitHub Releases, plus local cryptographic hygiene checks.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use keyko_core::{is_encrypted_key_file, is_pq_public_key, is_public_key};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::commands::{CheckSeverity, inspect_project};
use crate::config::{Project, is_valid_advisory_id};
use crate::http::{audit_agent, validate_https_url};
use crate::keys::{
    KeyCmd, Keys, UserConfig, parse_key_pairs, personal_key_file, pub_sidecar,
    read_key_cmd_pub_cache, shell_quote,
};
use crate::sops::{DetectedSops, MIN_SOPS_VERSION, SOPS_VERSION, detect_sops};
use crate::{Result, fail};

const DEFAULT_OSV_URL: &str = "https://api.osv.dev";
const DEFAULT_GITHUB_URL: &str = "https://github.com";
const KEYKO_REPO: &str = "pokedotdev/keyko";
const SOPS_REPO: &str = "getsops/sops";

const CACHE_SCHEMA_VERSION: u32 = 1;
const CACHE_TTL_SECS: u64 = 3600;
const MAX_AUDIT_BODY: u64 = 1024 * 1024;
const MAX_OSV_VULNS: usize = 50;

pub struct AuditOptions {
    pub offline: bool,
    pub json: bool,
    pub strict: bool,
    pub no_cache: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Severity {
    Error,
    Warning,
    Info,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct CachedAdvisory {
    id: String,
    aliases: Vec<String>,
    component: String,
    upstream: bool,
    summary: String,
    fixed: Vec<String>,
    url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct AuditCache {
    schema_version: u32,
    fetched_at: u64,
    keyko_version: String,
    age_version: Option<String>,
    sops_version: Option<String>,
    osv_url: String,
    github_url: String,
    advisories: Vec<CachedAdvisory>,
    latest_keyko: Option<String>,
    latest_sops: Option<String>,
}

#[derive(Debug, Serialize)]
struct AuditReport {
    ok: bool,
    strict: bool,
    offline: bool,
    cached: bool,
    versions: VersionsReport,
    advisories: Vec<AdvisoryReport>,
    findings: Vec<FindingReport>,
    summary: SummaryReport,
}

#[derive(Debug, Serialize)]
struct VersionsReport {
    keyko: String,
    latest_keyko: Option<String>,
    age: Option<String>,
    sops: Option<String>,
    sops_source: Option<String>,
    latest_sops: Option<String>,
}

#[derive(Debug, Serialize)]
struct AdvisoryReport {
    id: String,
    aliases: Vec<String>,
    component: String,
    upstream: bool,
    severity: Severity,
    ignored: bool,
    summary: String,
    fixed: Vec<String>,
    url: String,
}

#[derive(Debug, Serialize)]
struct FindingReport {
    severity: Severity,
    category: &'static str,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    remediation: Option<String>,
}

#[derive(Debug, Serialize)]
struct SummaryReport {
    errors: usize,
    warnings: usize,
    info: usize,
}

#[derive(Debug, Clone)]
struct QuerySpec {
    component: &'static str,
    ecosystem: &'static str,
    package: String,
    version: String,
    upstream: bool,
}

#[derive(Debug, Serialize)]
struct OsvBatchRequest<'a> {
    queries: Vec<OsvQuery<'a>>,
}

#[derive(Debug, Serialize)]
struct OsvQuery<'a> {
    package: OsvPackage<'a>,
    version: &'a str,
}

#[derive(Debug, Serialize)]
struct OsvPackage<'a> {
    ecosystem: &'a str,
    name: &'a str,
}

#[derive(Debug, Deserialize)]
struct OsvBatchResponse {
    #[serde(default)]
    results: Vec<OsvBatchResult>,
}

#[derive(Debug, Deserialize)]
struct OsvBatchResult {
    #[serde(default)]
    vulns: Vec<OsvBatchVuln>,
}

#[derive(Debug, Deserialize)]
struct OsvBatchVuln {
    id: String,
}

#[derive(Debug, Deserialize)]
struct OsvVuln {
    id: String,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    summary: Option<String>,
    #[serde(default)]
    details: Option<String>,
    #[serde(default)]
    affected: Vec<OsvAffected>,
    #[serde(default)]
    references: Vec<OsvReference>,
}

#[derive(Debug, Deserialize)]
struct OsvAffected {
    #[serde(default)]
    package: Option<OsvAffectedPackage>,
    #[serde(default)]
    ranges: Vec<OsvRange>,
}

#[derive(Debug, Deserialize)]
struct OsvAffectedPackage {
    #[serde(default)]
    ecosystem: Option<String>,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OsvRange {
    #[serde(default)]
    events: Vec<OsvEvent>,
}

#[derive(Debug, Deserialize)]
struct OsvEvent {
    #[serde(default)]
    fixed: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OsvReference {
    #[serde(rename = "type", default)]
    ref_type: Option<String>,
    #[serde(default)]
    url: Option<String>,
}

struct CacheKey<'a> {
    keyko_version: &'a str,
    age_version: Option<&'a str>,
    sops_version: Option<&'a str>,
    osv_url: &'a str,
    github_url: &'a str,
}

struct RemoteState {
    cached: bool,
    advisories: Vec<CachedAdvisory>,
    latest_keyko: Option<String>,
    latest_sops: Option<String>,
}

pub fn run(cwd: &Path, opts: AuditOptions) -> Result<()> {
    let keyko_ver = env!("CARGO_PKG_VERSION").to_string();
    let age_ver = option_env!("KEYKO_AGE_VERSION")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let mut findings = Vec::new();
    let mut ignore_advisories = BTreeSet::new();
    let project_result = Project::try_find(cwd);
    let project_root = match &project_result {
        Ok(Some(p)) => Some(p.root.clone()),
        _ => None,
    };

    let sops_info = match detect_sops(project_root.as_deref()) {
        Ok(info) => info,
        Err(e) => {
            findings.push(FindingReport {
                severity: Severity::Error,
                category: "sops",
                message: e.to_string(),
                remediation: None,
            });
            None
        }
    };
    let sops_ver = sops_info.as_ref().map(|s| s.version.clone());
    let sops_source = sops_info.as_ref().map(|s| s.source.to_string());

    // Local hygiene checks (100% offline, never prompt for passphrases).
    if age_ver.is_none() {
        findings.push(FindingReport {
            severity: Severity::Info,
            category: "version",
            message: "could not determine compiled age crate version; skipped age OSV check".into(),
            remediation: None,
        });
    }
    let personal_path = personal_key_file();
    let user_cfg = match UserConfig::load() {
        Ok(cfg) => Some(cfg),
        Err(e) => {
            findings.push(FindingReport {
                severity: Severity::Error,
                category: "user_config",
                message: e.to_string(),
                remediation: None,
            });
            None
        }
    };
    let active_key_cmd = if std::env::var_os("KEYKO_KEY_FILE").is_some_and(|v| !v.is_empty()) {
        None
    } else if let Some(cmd_str) = std::env::var_os("KEYKO_KEY_CMD")
        .and_then(|v| v.into_string().ok())
        .filter(|v| !v.trim().is_empty())
    {
        Some(KeyCmd::Shell(cmd_str))
    } else {
        user_cfg.as_ref().and_then(|c| c.key_cmd.clone())
    };
    if let Some(cmd) = &active_key_cmd {
        match read_key_cmd_pub_cache(cmd) {
            Some(pubs) if pubs.iter().any(|k| is_pq_public_key(k)) => {
                findings.push(FindingReport {
                    severity: Severity::Info,
                    category: "personal_key",
                    message: "personal key is managed by key_cmd and post-quantum hybrid (cached)"
                        .into(),
                    remediation: None,
                });
            }
            Some(_) => {
                findings.push(FindingReport {
                    severity: Severity::Warning,
                    category: "personal_key",
                    message: "personal key managed by key_cmd uses legacy X25519 (cached)".into(),
                    remediation: Some(
                        "generate a post-quantum key with keyko keygen --out ..., store it in your secret manager, and update [people]".into(),
                    ),
                });
            }
            None => {
                findings.push(FindingReport {
                    severity: Severity::Info,
                    category: "personal_key",
                    message: "personal key is managed by key_cmd (no cached public key yet; run keyko whoami to populate)".into(),
                    remediation: None,
                });
            }
        }
    } else {
        inspect_key_file(
            &personal_path,
            "personal key",
            "personal_key",
            true,
            "keyko keygen --upgrade".into(),
            "keyko keygen --lock".into(),
            &mut findings,
        );
    }
    let agent_key_path = std::env::var_os("KEYKO_AGENT_KEY_FILE")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| user_cfg.as_ref().and_then(UserConfig::agent_key_path));
    if let Some(agent_path) = agent_key_path {
        let quoted = shell_quote(&agent_path.display().to_string());
        inspect_key_file(
            &agent_path,
            "agent key",
            "agent_key",
            true,
            format!("KEYKO_KEY_FILE={quoted} keyko keygen --upgrade"),
            format!("keyko keygen --lock --out {quoted}"),
            &mut findings,
        );
    }
    match project_result {
        Ok(Some(project)) => {
            ignore_advisories.extend(project.config.ignore_advisories.iter().cloned());
            let bg_path = Keys::new(&project).break_glass_file();
            let same_path = bg_path == personal_path
                || (bg_path.canonicalize().ok().is_some()
                    && bg_path.canonicalize().ok() == personal_path.canonicalize().ok());
            if !same_path && std::fs::symlink_metadata(&bg_path).is_ok() {
                let quoted_bg = shell_quote(&bg_path.display().to_string());
                inspect_key_file(
                    &bg_path,
                    "break-glass key",
                    "break_glass_key",
                    false,
                    "generate a new PQ key with keyko keygen --out ... and run keyko rekey --rotate"
                        .into(),
                    format!("keyko keygen --lock --out {quoted_bg}"),
                    &mut findings,
                );
            }
            match inspect_project(&project, false) {
                Ok(project_findings) => {
                    for f in project_findings {
                        findings.push(FindingReport {
                            severity: match f.severity {
                                CheckSeverity::Error => Severity::Error,
                                CheckSeverity::Warning => Severity::Warning,
                            },
                            category: "project",
                            message: f.message,
                            remediation: f.remediation,
                        });
                    }
                }
                Err(e) => findings.push(FindingReport {
                    severity: Severity::Error,
                    category: "project",
                    message: e.to_string(),
                    remediation: None,
                }),
            }
        }
        Ok(None) => findings.push(FindingReport {
            severity: Severity::Info,
            category: "project",
            message: "no secrets/config.toml found; skipped project checks".into(),
            remediation: None,
        }),
        Err(e) => findings.push(FindingReport {
            severity: Severity::Error,
            category: "project",
            message: e.to_string(),
            remediation: None,
        }),
    }

    if let Some(sops) = &sops_info
        && sops.source != "pinned"
        && sops.parsed < MIN_SOPS_VERSION
    {
        findings.push(FindingReport {
            severity: Severity::Warning,
            category: "version",
            message: format!(
                "installed sops {} ({}) is older than {}.{}.{} (needed for post-quantum keys); keyko will download sops {SOPS_VERSION}",
                sops.version, sops.source, MIN_SOPS_VERSION.0, MIN_SOPS_VERSION.1, MIN_SOPS_VERSION.2
            ),
            remediation: Some(format!(
                "upgrade sops to {}.{}.{} or later",
                MIN_SOPS_VERSION.0, MIN_SOPS_VERSION.1, MIN_SOPS_VERSION.2
            )),
        });
    }

    // Remote checks (OSV.dev + GitHub Releases), unless --offline.
    let remote = if opts.offline {
        findings.push(FindingReport {
            severity: Severity::Info,
            category: "network",
            message: "offline mode: skipped OSV.dev and GitHub Releases checks".into(),
            remediation: None,
        });
        RemoteState {
            cached: false,
            advisories: Vec::new(),
            latest_keyko: None,
            latest_sops: None,
        }
    } else {
        fetch_or_load_remote(
            &opts,
            &keyko_ver,
            age_ver.as_deref(),
            sops_info.as_ref(),
            &mut findings,
        )
    };

    // Classify advisories (Option B) and check versions.
    let mut advisories = Vec::with_capacity(remote.advisories.len());
    for adv in remote.advisories {
        let matches_ignore = ignore_advisories.contains(&adv.id)
            || adv.aliases.iter().any(|a| ignore_advisories.contains(a));
        let ignored = adv.upstream && matches_ignore;
        if !adv.upstream && matches_ignore {
            findings.push(FindingReport {
                severity: Severity::Warning,
                category: "advisory",
                message: format!("ignore_advisories cannot silence keyko advisory {}", adv.id),
                remediation: Some("remove it from ignore_advisories in secrets/config.toml".into()),
            });
        }
        let (severity, finding) = classify_advisory(&adv, ignored);
        findings.push(finding);
        advisories.push(AdvisoryReport {
            id: adv.id,
            aliases: adv.aliases,
            component: adv.component,
            upstream: adv.upstream,
            severity,
            ignored,
            summary: adv.summary,
            fixed: adv.fixed,
            url: adv.url,
        });
    }

    if let Some(latest) = &remote.latest_keyko
        && is_newer_version(latest, &keyko_ver)
    {
        findings.push(FindingReport {
            severity: Severity::Warning,
            category: "version",
            message: format!("keyko {keyko_ver} is outdated; latest release is {latest}"),
            remediation: Some("update keyko to the latest release".into()),
        });
    }
    if let (Some(latest), Some(installed)) = (&remote.latest_sops, &sops_ver)
        && is_newer_version(latest, installed)
    {
        let source_note = sops_source.as_deref().unwrap_or("detected");
        findings.push(FindingReport {
            severity: Severity::Warning,
            category: "version",
            message: format!(
                "sops {installed} ({source_note}) is outdated; latest release is {latest}"
            ),
            remediation: Some("upgrade sops".into()),
        });
    }

    let errors = findings
        .iter()
        .filter(|f| f.severity == Severity::Error)
        .count();
    let warnings = findings
        .iter()
        .filter(|f| f.severity == Severity::Warning)
        .count();
    let info = findings
        .iter()
        .filter(|f| f.severity == Severity::Info)
        .count();
    let ok = errors == 0 && (!opts.strict || warnings == 0);

    let report = AuditReport {
        ok,
        strict: opts.strict,
        offline: opts.offline,
        cached: remote.cached,
        versions: VersionsReport {
            keyko: keyko_ver,
            latest_keyko: remote.latest_keyko,
            age: age_ver,
            sops: sops_ver,
            sops_source,
            latest_sops: remote.latest_sops,
        },
        advisories,
        findings,
        summary: SummaryReport {
            errors,
            warnings,
            info,
        },
    };

    if opts.json {
        let json = serde_json::to_string_pretty(&report)
            .map_err(|e| format!("cannot format audit JSON: {e}"))?;
        println!("{json}");
    } else {
        print_human(&report);
    }

    if ok {
        Ok(())
    } else {
        Err(crate::Error::reported())
    }
}

fn classify_advisory(adv: &CachedAdvisory, ignored: bool) -> (Severity, FindingReport) {
    let fixed_suffix = if adv.fixed.is_empty() {
        String::new()
    } else {
        format!(" (fixed in: {})", adv.fixed.join(", "))
    };
    if ignored && adv.upstream {
        return (
            Severity::Info,
            FindingReport {
                severity: Severity::Info,
                category: "advisory",
                message: format!(
                    "[ignored] {}: {} — {}{fixed_suffix} ({})",
                    adv.component, adv.id, adv.summary, adv.url
                ),
                remediation: None,
            },
        );
    }
    if !adv.upstream {
        return (
            Severity::Error,
            FindingReport {
                severity: Severity::Error,
                category: "advisory",
                message: format!(
                    "{}: {} — {}{fixed_suffix} ({})",
                    adv.component, adv.id, adv.summary, adv.url
                ),
                remediation: Some(
                    "update keyko and review the advisory to check if secret rotation is needed"
                        .into(),
                ),
            },
        );
    }
    (
        Severity::Warning,
        FindingReport {
            severity: Severity::Warning,
            category: "advisory",
            message: format!(
                "[upstream] {}: {} — {}{fixed_suffix} ({})",
                adv.component, adv.id, adv.summary, adv.url
            ),
            remediation: Some(format!(
                "upstream advisory in {}; may not affect keyko's subset. Update {}/keyko if applicable, or silence with ignore_advisories in secrets/config.toml",
                adv.component, adv.component
            )),
        },
    )
}

fn fetch_or_load_remote(
    opts: &AuditOptions,
    keyko_ver: &str,
    age_ver: Option<&str>,
    sops_info: Option<&DetectedSops>,
    findings: &mut Vec<FindingReport>,
) -> RemoteState {
    let osv_url = env_url("KEYKO_OSV_URL", DEFAULT_OSV_URL);
    let github_url = env_url("KEYKO_GITHUB_URL", DEFAULT_GITHUB_URL);

    let mut bad_url = false;
    if let Err(e) = validate_https_url(&osv_url, "OSV") {
        findings.push(FindingReport {
            severity: Severity::Error,
            category: "network",
            message: e.to_string(),
            remediation: None,
        });
        bad_url = true;
    }
    if let Err(e) = validate_https_url(&github_url, "GitHub") {
        findings.push(FindingReport {
            severity: Severity::Error,
            category: "network",
            message: e.to_string(),
            remediation: None,
        });
        bad_url = true;
    }
    if bad_url {
        return RemoteState {
            cached: false,
            advisories: Vec::new(),
            latest_keyko: None,
            latest_sops: None,
        };
    }

    let sops_ver = sops_info.map(|s| s.version.as_str());
    let cache_key = CacheKey {
        keyko_version: keyko_ver,
        age_version: age_ver,
        sops_version: sops_ver,
        osv_url: &osv_url,
        github_url: &github_url,
    };
    let now = now_unix_secs();
    let cache_file = cache_path();

    if !opts.no_cache
        && let Some(path) = &cache_file
        && let Some(cached) = read_cache(path, &cache_key, now)
    {
        return RemoteState {
            cached: true,
            advisories: cached.advisories,
            latest_keyko: cached.latest_keyko,
            latest_sops: cached.latest_sops,
        };
    }

    let agent = audit_agent();
    let specs = build_query_specs(keyko_ver, age_ver, sops_info);
    let (advisories, osv_ok) = match query_osv(&agent, &osv_url, &specs) {
        Ok((advs, warnings)) => {
            for w in warnings {
                findings.push(FindingReport {
                    severity: Severity::Warning,
                    category: "network",
                    message: w,
                    remediation: None,
                });
            }
            (advs, true)
        }
        Err(e) => {
            findings.push(FindingReport {
                severity: Severity::Error,
                category: "network",
                message: e.to_string(),
                remediation: Some("check network connectivity or run keyko audit --offline".into()),
            });
            (Vec::new(), false)
        }
    };

    let (latest_keyko, keyko_gh_ok) = match fetch_latest_release(&agent, &github_url, KEYKO_REPO) {
        Ok(ver) => (ver, true),
        Err(e) => {
            findings.push(FindingReport {
                severity: Severity::Warning,
                category: "network",
                message: e,
                remediation: None,
            });
            (None, false)
        }
    };
    let (latest_sops, sops_gh_ok) = match fetch_latest_release(&agent, &github_url, SOPS_REPO) {
        Ok(ver) => (ver, true),
        Err(e) => {
            findings.push(FindingReport {
                severity: Severity::Warning,
                category: "network",
                message: e,
                remediation: None,
            });
            (None, false)
        }
    };

    if osv_ok
        && keyko_gh_ok
        && sops_gh_ok
        && let Some(path) = &cache_file
    {
        let entry = AuditCache {
            schema_version: CACHE_SCHEMA_VERSION,
            fetched_at: now,
            keyko_version: keyko_ver.to_string(),
            age_version: age_ver.map(str::to_string),
            sops_version: sops_ver.map(str::to_string),
            osv_url,
            github_url,
            advisories: advisories.clone(),
            latest_keyko: latest_keyko.clone(),
            latest_sops: latest_sops.clone(),
        };
        let _ = write_cache(path, &entry);
    }

    RemoteState {
        cached: false,
        advisories,
        latest_keyko,
        latest_sops,
    }
}

fn env_url(var: &str, default: &str) -> String {
    std::env::var(var)
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| default.to_string())
}

fn build_query_specs(
    keyko_ver: &str,
    age_ver: Option<&str>,
    sops_info: Option<&DetectedSops>,
) -> Vec<QuerySpec> {
    let mut specs = vec![
        QuerySpec {
            component: "keyko",
            ecosystem: "crates.io",
            package: "keyko".into(),
            version: keyko_ver.into(),
            upstream: false,
        },
        QuerySpec {
            component: "keyko",
            ecosystem: "crates.io",
            package: "keyko-core".into(),
            version: keyko_ver.into(),
            upstream: false,
        },
        QuerySpec {
            component: "keyko",
            ecosystem: "npm",
            package: "@pokedotdev/keyko".into(),
            version: keyko_ver.into(),
            upstream: false,
        },
    ];
    if let Some(age) = age_ver {
        specs.push(QuerySpec {
            component: "age",
            ecosystem: "crates.io",
            package: "age".into(),
            version: age.into(),
            upstream: true,
        });
    }
    if let Some(sops) = sops_info {
        let module = if sops.parsed.0 >= 2 {
            format!("github.com/getsops/sops/v{}", sops.parsed.0)
        } else {
            "github.com/getsops/sops".into()
        };
        specs.push(QuerySpec {
            component: "sops",
            ecosystem: "Go",
            package: module,
            version: sops.version.clone(),
            upstream: true,
        });
        if sops.parsed < (3, 8, 0) {
            let legacy_module = if sops.parsed.0 >= 2 {
                format!("go.mozilla.org/sops/v{}", sops.parsed.0)
            } else {
                "go.mozilla.org/sops".into()
            };
            specs.push(QuerySpec {
                component: "sops",
                ecosystem: "Go",
                package: legacy_module,
                version: sops.version.clone(),
                upstream: true,
            });
        }
    }
    specs
}

fn query_osv(
    agent: &ureq::Agent,
    osv_base: &str,
    specs: &[QuerySpec],
) -> Result<(Vec<CachedAdvisory>, Vec<String>)> {
    let payload = serde_json::to_string(&OsvBatchRequest {
        queries: specs
            .iter()
            .map(|s| OsvQuery {
                package: OsvPackage {
                    ecosystem: s.ecosystem,
                    name: &s.package,
                },
                version: &s.version,
            })
            .collect(),
    })
    .map_err(|e| format!("cannot encode OSV query: {e}"))?;

    let batch_url = format!("{}/v1/querybatch", osv_base.trim_end_matches('/'));
    let mut response = agent
        .post(&batch_url)
        .header("content-type", "application/json")
        .send(payload)
        .map_err(|e| format!("cannot reach OSV.dev at {osv_base}: {e}"))?;
    if response.status() != 200 {
        let detail = read_bounded_body(&mut response, "OSV.dev querybatch")
            .ok()
            .map(|b| {
                let msg = serde_json::from_str::<serde_json::Value>(&b)
                    .ok()
                    .and_then(|v| {
                        v.get("message")
                            .and_then(|m| m.as_str())
                            .map(str::to_string)
                    })
                    .unwrap_or(b);
                sanitize_terminal(&msg)
            })
            .filter(|s| !s.is_empty());
        return match detail {
            Some(msg) => fail(format!(
                "OSV.dev querybatch returned HTTP {}: {msg}",
                response.status()
            )),
            None => fail(format!(
                "OSV.dev querybatch returned HTTP {}",
                response.status()
            )),
        };
    }
    let body = read_bounded_body(&mut response, "OSV.dev querybatch")?;
    let batch: OsvBatchResponse = serde_json::from_str(&body)
        .map_err(|e| format!("OSV.dev querybatch returned invalid JSON: {e}"))?;
    if batch.results.len() != specs.len() {
        return fail(format!(
            "OSV.dev querybatch returned {} results for {} queries",
            batch.results.len(),
            specs.len()
        ));
    }

    let mut warnings = Vec::new();
    let mut unique_ids = Vec::new();
    let mut id_specs: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut truncated = false;

    for (spec_idx, result) in batch.results.into_iter().enumerate() {
        for vuln in result.vulns {
            if !is_valid_advisory_id(&vuln.id) {
                warnings.push(format!(
                    "OSV.dev returned an invalid advisory ID {:?}",
                    sanitize_terminal(&vuln.id)
                ));
                continue;
            }
            if let Some(list) = id_specs.get_mut(&vuln.id) {
                if !list.contains(&spec_idx) {
                    list.push(spec_idx);
                }
                continue;
            }
            if unique_ids.len() >= MAX_OSV_VULNS {
                truncated = true;
                continue;
            }
            unique_ids.push(vuln.id.clone());
            id_specs.insert(vuln.id, vec![spec_idx]);
        }
    }
    if truncated {
        warnings.push(format!(
            "OSV.dev returned more than {MAX_OSV_VULNS} vulnerabilities; truncated details to {MAX_OSV_VULNS}"
        ));
    }

    let mut raw_advisories = Vec::new();
    for id in unique_ids {
        let vuln_url = format!("{}/v1/vulns/{id}", osv_base.trim_end_matches('/'));
        let mut resp = agent
            .get(&vuln_url)
            .call()
            .map_err(|e| format!("cannot fetch OSV.dev advisory {id}: {e}"))?;
        if resp.status() != 200 {
            return fail(format!(
                "OSV.dev advisory {id} returned HTTP {}",
                resp.status()
            ));
        }
        let body = read_bounded_body(&mut resp, &format!("OSV.dev advisory {id}"))?;
        let vuln: OsvVuln = serde_json::from_str(&body)
            .map_err(|e| format!("OSV.dev advisory {id} returned invalid JSON: {e}"))?;

        let spec_indices = &id_specs[&id];
        let mut components: Vec<(&'static str, bool)> = Vec::new();
        for &idx in spec_indices {
            let spec = &specs[idx];
            if let Some(existing) = components.iter_mut().find(|(c, _)| *c == spec.component) {
                existing.1 &= spec.upstream;
            } else {
                components.push((spec.component, spec.upstream));
            }
        }

        let safe_id = sanitize_terminal(&vuln.id);
        let safe_id = if safe_id.is_empty() {
            id.clone()
        } else {
            safe_id
        };
        let summary = sanitize_terminal(
            vuln.summary
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| {
                    vuln.details
                        .as_deref()
                        .and_then(|d| d.lines().find(|l| !l.trim().is_empty()))
                })
                .unwrap_or("No summary provided"),
        );
        let url = extract_advisory_url(&vuln, &safe_id);

        for (component, upstream) in components {
            let comp_specs: Vec<&QuerySpec> = spec_indices
                .iter()
                .map(|&i| &specs[i])
                .filter(|s| s.component == component)
                .collect();
            let fixed = extract_fixed_versions(&vuln.affected, &comp_specs);
            let mut aliases = Vec::new();
            for alias in &vuln.aliases {
                let clean = sanitize_terminal(alias);
                if !clean.is_empty() && clean != safe_id && !aliases.contains(&clean) {
                    aliases.push(clean);
                }
            }
            raw_advisories.push(CachedAdvisory {
                id: safe_id.clone(),
                aliases,
                component: component.to_string(),
                upstream,
                summary: summary.clone(),
                fixed,
                url: url.clone(),
            });
        }
    }

    Ok((dedup_advisories(raw_advisories), warnings))
}

fn read_bounded_body(
    response: &mut ureq::http::Response<ureq::Body>,
    label: &str,
) -> Result<String> {
    response
        .body_mut()
        .with_config()
        .limit(MAX_AUDIT_BODY)
        .read_to_string()
        .map_err(|e| format!("cannot read {label} response: {e}").into())
}

fn extract_fixed_versions(affected: &[OsvAffected], specs: &[&QuerySpec]) -> Vec<String> {
    let mut matching = Vec::new();
    let mut fallback = Vec::new();

    for entry in affected {
        let is_match = entry.package.as_ref().is_some_and(|pkg| {
            specs.iter().any(|s| {
                pkg.ecosystem
                    .as_deref()
                    .is_some_and(|e| e.eq_ignore_ascii_case(s.ecosystem))
                    && pkg.name.as_deref() == Some(s.package.as_str())
            })
        });
        for range in &entry.ranges {
            for event in &range.events {
                if let Some(fixed) = &event.fixed {
                    let clean = sanitize_terminal(fixed);
                    if clean.is_empty() {
                        continue;
                    }
                    if is_match {
                        if !matching.contains(&clean) {
                            matching.push(clean);
                        }
                    } else if entry.package.is_none() && !fallback.contains(&clean) {
                        fallback.push(clean);
                    }
                }
            }
        }
    }

    if matching.is_empty() {
        fallback
    } else {
        matching
    }
}

fn extract_advisory_url(vuln: &OsvVuln, safe_id: &str) -> String {
    let is_http = |u: &str| u.starts_with("https://") || u.starts_with("http://");
    let clean_url = |raw: &str| {
        let cleaned = sanitize_terminal(raw);
        (is_http(&cleaned) && !cleaned.contains(char::is_whitespace)).then_some(cleaned)
    };
    if let Some(url) = vuln
        .references
        .iter()
        .filter(|r| {
            r.ref_type
                .as_deref()
                .is_some_and(|t| t.eq_ignore_ascii_case("ADVISORY"))
        })
        .find_map(|r| r.url.as_deref().and_then(clean_url))
    {
        return url;
    }
    if let Some(url) = vuln
        .references
        .iter()
        .find_map(|r| r.url.as_deref().and_then(clean_url))
    {
        return url;
    }
    format!("https://osv.dev/vulnerability/{safe_id}")
}

fn dedup_advisories(items: Vec<CachedAdvisory>) -> Vec<CachedAdvisory> {
    let mut out: Vec<CachedAdvisory> = Vec::new();
    for item in items {
        let ids_overlap = |a: &CachedAdvisory, b: &CachedAdvisory| {
            let b_ids = std::iter::once(b.id.as_str()).chain(b.aliases.iter().map(String::as_str));
            let a_has = |x: &str| a.id == x || a.aliases.iter().any(|y| y == x);
            b_ids.into_iter().any(a_has)
        };
        if let Some(existing) = out
            .iter_mut()
            .find(|e| e.component == item.component && ids_overlap(e, &item))
        {
            existing.upstream &= item.upstream;
            if item.id != existing.id && !existing.aliases.contains(&item.id) {
                existing.aliases.push(item.id);
            }
            for alias in item.aliases {
                if alias != existing.id && !existing.aliases.contains(&alias) {
                    existing.aliases.push(alias);
                }
            }
            for fixed in item.fixed {
                if !existing.fixed.contains(&fixed) {
                    existing.fixed.push(fixed);
                }
            }
            if existing.summary == "No summary provided" && item.summary != "No summary provided" {
                existing.summary = item.summary;
            }
            if existing.url.starts_with("https://osv.dev/vulnerability/")
                && !item.url.starts_with("https://osv.dev/vulnerability/")
            {
                existing.url = item.url;
            }
        } else {
            out.push(item);
        }
    }
    out
}

fn fetch_latest_release(
    agent: &ureq::Agent,
    github_base: &str,
    repo: &str,
) -> std::result::Result<Option<String>, String> {
    let url = format!(
        "{}/{repo}/releases/latest",
        github_base.trim_end_matches('/')
    );
    let response = agent
        .get(&url)
        .call()
        .map_err(|e| format!("cannot reach GitHub Releases for {repo}: {e}"))?;
    match response.status().as_u16() {
        301 | 302 | 303 | 307 | 308 => {
            let Some(location) = response
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
            else {
                return Ok(None);
            };
            Ok(parse_release_tag_location(location))
        }
        404 => Ok(None),
        status => Err(format!("GitHub Releases for {repo} returned HTTP {status}")),
    }
}

pub(crate) fn parse_semver(s: &str) -> Option<(u32, u32, u32)> {
    let s = s.trim().strip_prefix('v').unwrap_or(s.trim());
    let mut parts = s.split('.');
    let major = parts.next()?;
    let minor = parts.next()?;
    let patch = parts.next()?;
    if parts.next().is_some()
        || [major, minor, patch]
            .iter()
            .any(|p| p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    Some((
        major.parse().ok()?,
        minor.parse().ok()?,
        patch.parse().ok()?,
    ))
}

fn is_newer_version(candidate: &str, current: &str) -> bool {
    match (parse_semver(candidate), parse_semver(current)) {
        (Some(a), Some(b)) => a > b,
        _ => false,
    }
}

pub(crate) fn parse_release_tag_location(location: &str) -> Option<String> {
    let (_, after) = location.split_once("/releases/tag/")?;
    let tag = after
        .split(['?', '#'])
        .next()?
        .trim_end_matches('/')
        .strip_prefix('v')
        .unwrap_or(after.split(['?', '#']).next()?.trim_end_matches('/'));
    let (major, minor, patch) = parse_semver(tag)?;
    Some(format!("{major}.{minor}.{patch}"))
}

fn is_hidden_bidi_or_format(c: char) -> bool {
    matches!(
        c,
        '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}'
    )
}

pub(crate) fn sanitize_terminal(input: &str) -> String {
    let mut stripped = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for next in chars.by_ref() {
                        if ('@'..='~').contains(&next) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    chars.next();
                    while let Some(next) = chars.next() {
                        if next == '\x07' {
                            break;
                        }
                        if next == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    chars.next();
                }
                None => {}
            }
            continue;
        }
        if is_hidden_bidi_or_format(c) {
            continue;
        }
        if c.is_control() {
            stripped.push(' ');
        } else {
            stripped.push(c);
        }
    }
    let collapsed = stripped.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut count = collapsed.chars();
    let head: String = count.by_ref().take(199).collect();
    if count.next().is_some() {
        format!("{head}…")
    } else if collapsed.chars().count() == 200 {
        collapsed
    } else {
        head
    }
}

fn inspect_key_file(
    path: &Path,
    label: &str,
    category: &'static str,
    emit_missing_info: bool,
    upgrade_fix: String,
    lock_fix: String,
    findings: &mut Vec<FindingReport>,
) {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if emit_missing_info {
                findings.push(FindingReport {
                    severity: Severity::Info,
                    category,
                    message: format!("no {label} at {}", path.display()),
                    remediation: None,
                });
            }
            return;
        }
        Err(e) => {
            findings.push(FindingReport {
                severity: Severity::Warning,
                category,
                message: format!("cannot inspect {}: {e}", path.display()),
                remediation: None,
            });
            return;
        }
        Ok(_) => {}
    }

    #[cfg(unix)]
    if let Ok(meta) = std::fs::metadata(path) {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            findings.push(FindingReport {
                severity: Severity::Warning,
                category,
                message: format!(
                    "{} has permissions {:04o}; private keys should be 0600",
                    path.display(),
                    mode
                ),
                remediation: Some(format!(
                    "chmod 600 {}",
                    shell_quote(&path.display().to_string())
                )),
            });
        }
    }

    let text = match std::fs::read_to_string(path) {
        Ok(s) => Zeroizing::new(s),
        Err(e) => {
            findings.push(FindingReport {
                severity: Severity::Warning,
                category,
                message: format!("cannot read {}: {e}", path.display()),
                remediation: None,
            });
            return;
        }
    };

    if is_encrypted_key_file(&text) {
        let sidecar = pub_sidecar(path);
        let public_keys: Vec<String> = std::fs::read_to_string(&sidecar)
            .ok()
            .map(|s| {
                s.lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty() && !l.starts_with('#') && is_public_key(l))
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();

        if public_keys.is_empty() {
            findings.push(FindingReport {
                severity: Severity::Info,
                category,
                message: format!(
                    "{label} {} is passphrase-protected (no .pub sidecar to check key type)",
                    path.display()
                ),
                remediation: None,
            });
        } else if !public_keys.iter().any(|k| is_pq_public_key(k)) {
            findings.push(FindingReport {
                severity: Severity::Warning,
                category,
                message: format!(
                    "{label} {} is passphrase-protected, but uses legacy X25519",
                    path.display()
                ),
                remediation: Some(upgrade_fix),
            });
        } else {
            findings.push(FindingReport {
                severity: Severity::Info,
                category,
                message: format!(
                    "{label} {} is passphrase-protected and post-quantum hybrid",
                    path.display()
                ),
                remediation: None,
            });
        }
        return;
    }

    let (private, public) = parse_key_pairs(&text);
    drop(private);
    if public.is_empty() {
        findings.push(FindingReport {
            severity: Severity::Warning,
            category,
            message: format!("{} holds no valid age key", path.display()),
            remediation: None,
        });
        return;
    }
    if !public.iter().any(|k| is_pq_public_key(k)) {
        findings.push(FindingReport {
            severity: Severity::Warning,
            category,
            message: format!(
                "{label} {} uses legacy X25519; upgrade to post-quantum hybrid",
                path.display()
            ),
            remediation: Some(upgrade_fix),
        });
    }
    findings.push(FindingReport {
        severity: Severity::Info,
        category,
        message: format!(
            "{label} {} is unencrypted on disk; consider locking it with a passphrase",
            path.display()
        ),
        remediation: Some(lock_fix),
    });
}

fn cache_path() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_CACHE_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(|h| PathBuf::from(h).join(".cache"))
        })?;
    Some(base.join("keyko").join("audit-cache.json"))
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn sanitize_cached_advisory(adv: CachedAdvisory) -> Option<CachedAdvisory> {
    let id = sanitize_terminal(&adv.id);
    if !is_valid_advisory_id(&id) {
        return None;
    }
    let component = sanitize_terminal(&adv.component);
    if component.is_empty() {
        return None;
    }
    let aliases = adv
        .aliases
        .into_iter()
        .map(|a| sanitize_terminal(&a))
        .filter(|a| !a.is_empty() && a != &id)
        .collect();
    let fixed = adv
        .fixed
        .into_iter()
        .map(|f| sanitize_terminal(&f))
        .filter(|f| !f.is_empty())
        .collect();
    let clean_url = sanitize_terminal(&adv.url);
    let url = if (clean_url.starts_with("https://") || clean_url.starts_with("http://"))
        && !clean_url.contains(char::is_whitespace)
    {
        clean_url
    } else {
        format!("https://osv.dev/vulnerability/{id}")
    };
    let summary = sanitize_terminal(&adv.summary);
    let summary = if summary.is_empty() {
        "No summary provided".into()
    } else {
        summary
    };
    Some(CachedAdvisory {
        id,
        aliases,
        component,
        upstream: adv.upstream,
        summary,
        fixed,
        url,
    })
}

fn read_cache(path: &Path, key: &CacheKey<'_>, now: u64) -> Option<AuditCache> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() || meta.len() > MAX_AUDIT_BODY {
        return None;
    }
    let text = std::fs::read_to_string(path).ok()?;
    let mut cache: AuditCache = serde_json::from_str(&text).ok()?;
    if cache.schema_version != CACHE_SCHEMA_VERSION {
        return None;
    }
    if cache.keyko_version != key.keyko_version
        || cache.age_version.as_deref() != key.age_version
        || cache.sops_version.as_deref() != key.sops_version
        || cache.osv_url != key.osv_url
        || cache.github_url != key.github_url
    {
        return None;
    }
    if now < cache.fetched_at || now - cache.fetched_at >= CACHE_TTL_SECS {
        return None;
    }
    cache.advisories = cache
        .advisories
        .into_iter()
        .filter_map(sanitize_cached_advisory)
        .collect();
    cache.latest_keyko = cache
        .latest_keyko
        .and_then(|v| parse_semver(&v).map(|(a, b, c)| format!("{a}.{b}.{c}")));
    cache.latest_sops = cache
        .latest_sops
        .and_then(|v| parse_semver(&v).map(|(a, b, c)| format!("{a}.{b}.{c}")));
    Some(cache)
}

fn write_cache(path: &Path, cache: &AuditCache) -> Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Ok(());
    }
    let Some(dir) = path.parent() else {
        return Ok(());
    };
    if !dir.exists() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true).mode(0o700);
            builder
                .create(dir)
                .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
        }
        #[cfg(not(unix))]
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    }
    let dir_meta = std::fs::symlink_metadata(dir)
        .map_err(|e| format!("cannot inspect {}: {e}", dir.display()))?;
    if dir_meta.file_type().is_symlink() {
        return Ok(());
    }
    let encoded =
        serde_json::to_string_pretty(cache).map_err(|e| format!("cannot encode cache: {e}"))?;
    let mut tmp = tempfile::Builder::new()
        .prefix(".audit-cache.")
        .tempfile_in(dir)
        .map_err(|e| format!("cannot create cache temp file: {e}"))?;
    tmp.write_all(encoded.as_bytes())
        .and_then(|_| tmp.as_file().sync_all())
        .map_err(|e| format!("cannot write cache temp file: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("cannot set cache permissions: {e}"))?;
    }
    tmp.persist(path)
        .map_err(|e| format!("cannot save cache {}: {}", path.display(), e.error))?;
    Ok(())
}

fn print_human(report: &AuditReport) {
    let mut components = vec![format!("keyko {}", report.versions.keyko)];
    if let Some(latest) = &report.versions.latest_keyko
        && is_newer_version(latest, &report.versions.keyko)
    {
        components[0].push_str(&format!(" (latest {latest})"));
    }
    if let Some(age) = &report.versions.age {
        components.push(format!("age {age}"));
    }
    if let Some(sops) = &report.versions.sops {
        let mut s = format!("sops {sops}");
        if let Some(latest) = &report.versions.latest_sops
            && is_newer_version(latest, sops)
        {
            s.push_str(&format!(" (latest {latest})"));
        }
        components.push(s);
    }
    let mode_tag = if report.offline {
        " [offline]"
    } else if report.cached {
        " [cached]"
    } else {
        ""
    };
    println!("keyko audit ({}){mode_tag}", components.join(", "));

    let print_group = |title: &str, severity: Severity| {
        let group: Vec<&FindingReport> = report
            .findings
            .iter()
            .filter(|f| f.severity == severity)
            .collect();
        if group.is_empty() {
            return;
        }
        println!("\n{title}:");
        for f in group {
            println!(
                "  - [{}] {}",
                sanitize_terminal(f.category),
                sanitize_terminal(&f.message)
            );
            if let Some(rem) = &f.remediation {
                println!("    fix: {}", sanitize_terminal(rem));
            }
        }
    };

    print_group("Errors", Severity::Error);
    print_group("Warnings", Severity::Warning);
    print_group("Info", Severity::Info);

    let status = if report.ok { "OK" } else { "FAILED" };
    println!(
        "\n{status}: {} error(s), {} warning(s), {} info",
        report.summary.errors, report.summary.warnings, report.summary.info
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_semver_and_release_locations() {
        assert_eq!(parse_semver("0.4.1"), Some((0, 4, 1)));
        assert_eq!(parse_semver("v3.13.3"), Some((3, 13, 3)));
        assert_eq!(parse_semver("3.13"), None);
        assert_eq!(parse_semver("3.13.3-rc1"), None);

        assert_eq!(
            parse_release_tag_location("https://github.com/pokedotdev/keyko/releases/tag/v0.5.0"),
            Some("0.5.0".into())
        );
        assert_eq!(
            parse_release_tag_location("/getsops/sops/releases/tag/v3.14.0/?utm=1#top"),
            Some("3.14.0".into())
        );
        assert_eq!(
            parse_release_tag_location("https://github.com/login?return_to=%2Fpokedotdev%2Fkeyko"),
            None
        );
        assert_eq!(
            parse_release_tag_location("https://github.com/org/repo/releases/tag/nightly"),
            None
        );
    }

    #[test]
    fn sanitizes_terminal_escape_sequences_and_controls() {
        let dirty = "\x1b[31mCRITICAL\x1b[0m\x1b]2;evil-title\x07\u{202E}bidi\u{2066}\nline2\t\r\n  done\x00!";
        assert_eq!(sanitize_terminal(dirty), "CRITICALbidi line2 done !");

        let osc_st = "ok \x1b]8;;https://evil\x1b\\link\x1b]8;;\x1b\\ text";
        assert_eq!(sanitize_terminal(osc_st), "ok link text");

        let long = "a".repeat(250);
        let truncated = sanitize_terminal(&long);
        assert_eq!(truncated.chars().count(), 200);
        assert!(truncated.ends_with('…'));
    }

    #[test]
    fn parses_osv_batch_dedups_aliases_and_classifies_option_b() {
        let batch: OsvBatchResponse = serde_json::from_str(
            r#"{
                "results": [
                    {},
                    {"vulns": [{"id": "GHSA-1111-2222-3333"}]},
                    {"vulns": [{"id": "../bad-id"}, {"id": "RUSTSEC-2024-0433"}]}
                ]
            }"#,
        )
        .unwrap();
        assert_eq!(batch.results.len(), 3);
        assert!(batch.results[0].vulns.is_empty());
        assert!(!is_valid_advisory_id(&batch.results[2].vulns[0].id));
        assert!(is_valid_advisory_id(&batch.results[2].vulns[1].id));

        let advs = dedup_advisories(vec![
            CachedAdvisory {
                id: "RUSTSEC-2024-0433".into(),
                aliases: vec!["GHSA-aaaa-bbbb-cccc".into()],
                component: "age".into(),
                upstream: true,
                summary: "Plugin arbitrary execution".into(),
                fixed: vec!["0.11.1".into()],
                url: "https://osv.dev/vulnerability/RUSTSEC-2024-0433".into(),
            },
            CachedAdvisory {
                id: "GHSA-aaaa-bbbb-cccc".into(),
                aliases: vec!["RUSTSEC-2024-0433".into(), "CVE-2024-9999".into()],
                component: "age".into(),
                upstream: true,
                summary: "Plugin arbitrary execution".into(),
                fixed: vec!["0.11.1".into()],
                url: "https://github.com/advisories/GHSA-aaaa-bbbb-cccc".into(),
            },
        ]);
        assert_eq!(advs.len(), 1);
        assert_eq!(advs[0].id, "RUSTSEC-2024-0433");
        assert_eq!(
            advs[0].aliases,
            vec!["GHSA-aaaa-bbbb-cccc", "CVE-2024-9999"]
        );
        assert_eq!(advs[0].fixed, vec!["0.11.1"]);
        assert_eq!(
            advs[0].url,
            "https://github.com/advisories/GHSA-aaaa-bbbb-cccc"
        );

        let (sev_upstream, finding_upstream) = classify_advisory(&advs[0], false);
        assert_eq!(sev_upstream, Severity::Warning);
        assert!(finding_upstream.message.starts_with("[upstream] "));
        assert!(
            !finding_upstream
                .remediation
                .as_deref()
                .unwrap()
                .contains("rotate")
        );

        let (sev_ignored, finding_ignored) = classify_advisory(&advs[0], true);
        assert_eq!(sev_ignored, Severity::Info);
        assert!(finding_ignored.message.starts_with("[ignored] "));

        let keyko_adv = CachedAdvisory {
            id: "GHSA-keyko-1".into(),
            aliases: vec![],
            component: "keyko".into(),
            upstream: false,
            summary: "Keyko bug".into(),
            fixed: vec!["0.5.1".into()],
            url: "https://osv.dev/vulnerability/GHSA-keyko-1".into(),
        };
        let (sev_keyko, finding_keyko) = classify_advisory(&keyko_adv, false);
        assert_eq!(sev_keyko, Severity::Error);
        assert!(
            finding_keyko
                .remediation
                .as_deref()
                .unwrap()
                .contains("rotation")
        );
        // Even if `ignored = true` were passed for a non-upstream advisory, classify_advisory
        // still treats it as Error.
        let (sev_keyko_forced, _) = classify_advisory(&keyko_adv, true);
        assert_eq!(sev_keyko_forced, Severity::Error);
    }

    #[test]
    fn queries_legacy_mozilla_module_for_old_sops() {
        let old = DetectedSops {
            version: "3.7.0".into(),
            parsed: (3, 7, 0),
            path: None,
            source: "PATH",
        };
        let specs = build_query_specs("0.4.1", Some("0.13.0"), Some(&old));
        assert!(
            specs
                .iter()
                .any(|s| s.package == "github.com/getsops/sops/v3")
        );
        assert!(specs.iter().any(|s| s.package == "go.mozilla.org/sops/v3"));

        let modern = DetectedSops {
            version: "3.13.3".into(),
            parsed: (3, 13, 3),
            path: None,
            source: "PATH",
        };
        let modern_specs = build_query_specs("0.4.1", Some("0.13.0"), Some(&modern));
        assert!(
            !modern_specs
                .iter()
                .any(|s| s.package.starts_with("go.mozilla.org"))
        );
    }

    #[test]
    fn extracts_fixed_versions_matching_package() {
        let vuln: OsvVuln = serde_json::from_str(
            r#"{
                "id": "GO-2026-0001",
                "affected": [
                    {
                        "package": {"ecosystem": "Go", "name": "github.com/other/pkg"},
                        "ranges": [{"events": [{"fixed": "1.2.3"}]}]
                    },
                    {
                        "package": {"ecosystem": "Go", "name": "github.com/getsops/sops/v3"},
                        "ranges": [{"events": [{"introduced": "0"}, {"fixed": "3.14.0"}]}]
                    }
                ]
            }"#,
        )
        .unwrap();
        let spec = QuerySpec {
            component: "sops",
            ecosystem: "Go",
            package: "github.com/getsops/sops/v3".into(),
            version: "3.13.3".into(),
            upstream: true,
        };
        assert_eq!(
            extract_fixed_versions(&vuln.affected, &[&spec]),
            vec!["3.14.0"]
        );

        // Unrelated named package fixed versions must never leak when target has none.
        let unrelated_only: OsvVuln = serde_json::from_str(
            r#"{
                "id": "GO-2026-0002",
                "affected": [{
                    "package": {"ecosystem": "Go", "name": "github.com/other/pkg"},
                    "ranges": [{"events": [{"fixed": "9.9.9"}]}]
                }]
            }"#,
        )
        .unwrap();
        assert!(extract_fixed_versions(&unrelated_only.affected, &[&spec]).is_empty());
    }

    #[test]
    fn cache_round_trips_expires_invalidates_and_rejects_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keyko/audit-cache.json");
        let entry = AuditCache {
            schema_version: CACHE_SCHEMA_VERSION,
            fetched_at: 1_000_000,
            keyko_version: "0.4.1".into(),
            age_version: Some("0.13.0".into()),
            sops_version: Some("3.13.3".into()),
            osv_url: DEFAULT_OSV_URL.into(),
            github_url: DEFAULT_GITHUB_URL.into(),
            advisories: Vec::new(),
            latest_keyko: Some("0.4.1".into()),
            latest_sops: Some("3.13.3".into()),
        };
        write_cache(&path, &entry).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let key = CacheKey {
            keyko_version: "0.4.1",
            age_version: Some("0.13.0"),
            sops_version: Some("3.13.3"),
            osv_url: DEFAULT_OSV_URL,
            github_url: DEFAULT_GITHUB_URL,
        };
        assert!(read_cache(&path, &key, 1_000_100).is_some());
        assert!(read_cache(&path, &key, 1_000_000 + CACHE_TTL_SECS).is_none());

        let diff_sops = CacheKey {
            sops_version: Some("3.14.0"),
            ..key
        };
        assert!(read_cache(&path, &diff_sops, 1_000_100).is_none());

        let symlink_path = dir.path().join("symlink-cache.json");
        std::os::unix::fs::symlink(&path, &symlink_path).unwrap();
        assert!(read_cache(&symlink_path, &key, 1_000_100).is_none());
        write_cache(&symlink_path, &entry).unwrap();

        // Tampered strings in cache are re-sanitized on read.
        let dirty_path = dir.path().join("dirty-cache.json");
        let dirty_entry = AuditCache {
            advisories: vec![CachedAdvisory {
                id: "GHSA-test-1".into(),
                aliases: vec!["\x1b[31mCVE-1\x1b[0m".into()],
                component: "sops".into(),
                upstream: true,
                summary: "\x1b[31mbad\x1b[0m\u{202E}msg".into(),
                fixed: vec!["3.14.0\x07".into()],
                url: "javascript:alert(1)".into(),
            }],
            latest_keyko: Some("0.5.0\x1b[31m".into()),
            ..entry
        };
        write_cache(&dirty_path, &dirty_entry).unwrap();
        let cleaned = read_cache(&dirty_path, &key, 1_000_100).unwrap();
        assert_eq!(cleaned.advisories[0].aliases, vec!["CVE-1"]);
        assert_eq!(cleaned.advisories[0].summary, "badmsg");
        assert_eq!(cleaned.advisories[0].fixed, vec!["3.14.0"]);
        assert_eq!(
            cleaned.advisories[0].url,
            "https://osv.dev/vulnerability/GHSA-test-1"
        );
        assert_eq!(cleaned.latest_keyko, None);
    }
}
