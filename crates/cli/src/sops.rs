//! Runs the `sops` binary, downloading a pinned release where it is not installed.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::keys::KeyEnv;
use crate::{Result, fail};

pub const SOPS_VERSION: &str = "3.13.3";
pub const MIN_SOPS_VERSION: (u32, u32, u32) = (3, 12, 0);

/// SHA-256 of each pinned sops release binary.
const SOPS_SUMS: [(&str, &str); 4] = [
    (
        "linux.amd64",
        "e5bec3346a873ae91d871550f3e698c1aad962aff462a080e40f25fde17fef6b",
    ),
    (
        "linux.arm64",
        "53b0abacd38ef1b12a66d6c100956691b9cefce018d91f81e73ddf7438b94d77",
    ),
    (
        "darwin.amd64",
        "42162d5cef10b74fcf80a045a70e658d7ce6e63d6ea1be6f347e44015714468d",
    ),
    (
        "darwin.arm64",
        "b97c0d434aab577dc40310e8d22ff9e45eef4c80638ab978daae9b4681c59286",
    ),
];

pub struct Sops {
    bin: PathBuf,
    config: PathBuf,
    /// An empty private directory sops gets as its config home, so it reads no key but the ones chosen.
    empty_home: tempfile::TempDir,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectedSops {
    pub version: String,
    pub parsed: (u32, u32, u32),
    pub path: Option<PathBuf>,
    pub source: &'static str,
}

/// Inspects which `sops` binary and version keyko would use without downloading or printing.
/// Verifies the SHA-256 of any cached binary before executing it.
pub fn detect_sops(project_root: Option<&Path>) -> Result<Option<DetectedSops>> {
    let keyko_sops = std::env::var_os("KEYKO_SOPS")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let path_env = std::env::var_os("PATH");
    let expected_sum = pinned_sum().ok();
    detect_sops_with(keyko_sops, path_env.as_deref(), project_root, expected_sum)
}

fn detect_sops_with(
    keyko_sops: Option<PathBuf>,
    path_env: Option<&std::ffi::OsStr>,
    project_root: Option<&Path>,
    expected_cache_sum: Option<&str>,
) -> Result<Option<DetectedSops>> {
    let make = |v: (u32, u32, u32), path: Option<PathBuf>, source: &'static str| DetectedSops {
        version: format!("{}.{}.{}", v.0, v.1, v.2),
        parsed: v,
        path,
        source,
    };

    if let Some(bin) = keyko_sops {
        return Ok(sops_version(&bin).map(|v| make(v, Some(bin), "KEYKO_SOPS")));
    }

    let mut older_path: Option<(PathBuf, (u32, u32, u32))> = None;
    if let Some(bin) = path_env.and_then(|p| which_in("sops", p))
        && let Some(v) = sops_version(&bin)
    {
        if v >= MIN_SOPS_VERSION {
            return Ok(Some(make(v, Some(bin), "PATH")));
        }
        older_path = Some((bin, v));
    }

    if let Some(root) = project_root {
        let cached = root.join(".cache").join(format!("sops-{SOPS_VERSION}"));
        match std::fs::symlink_metadata(&cached) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            _ => {
                let sum = expected_cache_sum.ok_or_else(|| {
                    format!(
                        "cached {} cannot be verified on this platform (no pinned checksum); remove it and retry",
                        cached.display()
                    )
                })?;
                if verify_cached_bin(&cached, sum)?
                    && let Some(v) = sops_version(&cached)
                {
                    return Ok(Some(make(v, Some(cached), "cache")));
                }
            }
        }
    }

    if let Some((bin, v)) = older_path {
        return Ok(Some(make(v, Some(bin), "PATH")));
    }

    let pinned = parse_sops_version(&format!("sops {SOPS_VERSION}")).expect("pinned semver");
    Ok(Some(make(pinned, None, "pinned")))
}

fn make_empty_home() -> Result<tempfile::TempDir> {
    let mut builder = tempfile::Builder::new();
    builder.prefix("keyko-empty-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    builder
        .tempdir()
        .map_err(|e| format!("cannot create temporary directory: {e}").into())
}

impl Sops {
    /// `KEYKO_SOPS`, else `sops` on PATH (if >= 3.12), else the pinned release cached in `<root>/.cache/`.
    pub fn locate(root: &Path, config: PathBuf) -> Result<Sops> {
        let bin = match std::env::var_os("KEYKO_SOPS").filter(|v| !v.is_empty()) {
            Some(bin) => {
                let bin = PathBuf::from(bin);
                if let Some(v) = sops_version(&bin)
                    && v < MIN_SOPS_VERSION
                {
                    eprintln!(
                        "keyko: KEYKO_SOPS={} is older than sops {}.{} (needed for post-quantum age keys)",
                        bin.display(),
                        MIN_SOPS_VERSION.0,
                        MIN_SOPS_VERSION.1
                    );
                }
                bin
            }
            None => match which("sops") {
                Some(bin) if sops_version(&bin).is_some_and(|v| v >= MIN_SOPS_VERSION) => bin,
                Some(bin) => {
                    eprintln!(
                        "keyko: {} is older than sops {}.{} (needed for post-quantum age keys); using sops {SOPS_VERSION}",
                        bin.display(),
                        MIN_SOPS_VERSION.0,
                        MIN_SOPS_VERSION.1
                    );
                    download(root)?
                }
                None => download(root)?,
            },
        };
        Ok(Sops {
            bin,
            config,
            empty_home: make_empty_home()?,
        })
    }

    /// Which sops `locate` would use, without downloading: `Ok((bin, where))`, or `Err` with
    /// what happens instead. For `keyko doctor`.
    pub fn probe(root: &Path) -> std::result::Result<(PathBuf, String), String> {
        let show = |v: Option<(u32, u32, u32)>| match v {
            Some((a, b, c)) => format!("{a}.{b}.{c}"),
            None => "of unknown version".into(),
        };
        let min = format!("{}.{}", MIN_SOPS_VERSION.0, MIN_SOPS_VERSION.1);
        if let Some(bin) = std::env::var_os("KEYKO_SOPS").filter(|v| !v.is_empty()) {
            let bin = PathBuf::from(bin);
            let version = sops_version(&bin);
            if version.is_some_and(|v| v < MIN_SOPS_VERSION) {
                return Err(format!(
                    "KEYKO_SOPS={} is sops {}, older than {min} (needed for post-quantum age keys)",
                    bin.display(),
                    show(version)
                ));
            }
            return Ok((bin, format!("sops {} from KEYKO_SOPS", show(version))));
        }
        let mut older = None;
        if let Some(bin) = which("sops") {
            let version = sops_version(&bin);
            if version.is_some_and(|v| v >= MIN_SOPS_VERSION) {
                return Ok((bin, format!("sops {} on PATH", show(version))));
            }
            older = Some(format!(
                "{} is sops {}, older than {min}; ",
                bin.display(),
                show(version)
            ));
        }
        let cached = root.join(".cache").join(format!("sops-{SOPS_VERSION}"));
        if pinned_sum().is_ok_and(|sum| verify_cached_bin(&cached, sum).unwrap_or(false)) {
            return Ok((
                cached,
                format!(
                    "{}sops {SOPS_VERSION} cached by keyko",
                    older.unwrap_or_default()
                ),
            ));
        }
        Err(format!(
            "{}keyko downloads sops {SOPS_VERSION} the first time it needs it",
            older.unwrap_or_else(|| "sops is not installed; ".into())
        ))
    }

    fn command(&self, key: &KeyEnv) -> Command {
        let mut cmd = Command::new(&self.bin);
        cmd.arg("--config")
            .arg(&self.config)
            .env_remove("KEYKO_PASSPHRASE")
            .env_remove("TIERKEY_PASSPHRASE");
        // sops would also read keys.txt under the user's config directory; point it elsewhere so
        // it uses exactly the identity keyko picked.
        let isolate = |cmd: &mut Command| {
            cmd.env("XDG_CONFIG_HOME", self.empty_home.path())
                .env_remove("SOPS_AGE_KEY_CMD")
                .env_remove("SOPS_AGE_SSH_PRIVATE_KEY_FILE");
        };
        match key {
            KeyEnv::Inherit => {}
            KeyEnv::Keys(keys) => {
                isolate(&mut cmd);
                cmd.env("SOPS_AGE_KEY", keys.as_str())
                    .env_remove("SOPS_AGE_KEY_FILE");
            }
            KeyEnv::None => {
                isolate(&mut cmd);
                cmd.env_remove("SOPS_AGE_KEY")
                    .env_remove("SOPS_AGE_KEY_FILE");
            }
        }
        cmd
    }

    /// Runs sops with `input` on stdin and returns its stdout. Its stderr goes to ours.
    pub fn output(&self, key: &KeyEnv, args: &[&str], input: Option<&[u8]>) -> Result<Vec<u8>> {
        let mut cmd = self.command(key);
        cmd.args(args)
            .stdin(if input.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("cannot run {}: {e}", self.bin.display()))?;
        if let Some(input) = input {
            let mut stdin = child.stdin.take().expect("piped stdin");
            // A write error shows up as sops failing, below.
            let _ = stdin.write_all(input);
        }
        let out = child
            .wait_with_output()
            .map_err(|e| format!("sops failed: {e}"))?;
        if !out.status.success() {
            return fail(format!("sops {} failed", args.first().unwrap_or(&"")));
        }
        Ok(out.stdout)
    }

    /// Runs sops attached to the terminal (`edit`).
    pub fn interactive(&self, key: &KeyEnv, args: &[&str]) -> Result<()> {
        let status = self
            .command(key)
            .args(args)
            .status()
            .map_err(|e| format!("cannot run {}: {e}", self.bin.display()))?;
        if !status.success() {
            return fail(format!("sops {} failed", args.first().unwrap_or(&"")));
        }
        Ok(())
    }

    /// Decrypts a file to dotenv text, in memory.
    pub fn decrypt(&self, key: &KeyEnv, file: &Path) -> Result<Zeroizing<String>> {
        let mut out = Zeroizing::new(self.output(
            key,
            &["decrypt", "--output-type", "dotenv", &path_str(file)?],
            None,
        )?);
        match String::from_utf8(std::mem::take(&mut *out)) {
            Ok(s) => Ok(Zeroizing::new(s)),
            Err(e) => {
                let mut bad = e.into_bytes();
                bad.zeroize();
                Err("sops returned text that is not UTF-8".into())
            }
        }
    }

    /// Encrypts dotenv text for the creation rule of `file`, returning the encrypted text.
    pub fn encrypt(&self, key: &KeyEnv, file: &Path, plain: &[u8]) -> Result<Vec<u8>> {
        let args = [
            "encrypt",
            "--filename-override",
            &path_str(file)?,
            "--input-type",
            "dotenv",
            "--output-type",
            "dotenv",
            "/dev/stdin",
        ];
        self.output(key, &args, Some(plain))
    }
}

pub fn path_str(path: &Path) -> Result<String> {
    path.to_str()
        .map(str::to_string)
        .ok_or_else(|| format!("{} is not UTF-8", path.display()).into())
}

fn which(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    which_in(name, &path)
}

fn which_in(name: &str, path: &std::ffi::OsStr) -> Option<PathBuf> {
    std::env::split_paths(path)
        .map(|dir| dir.join(name))
        .find(|p| {
            use std::os::unix::fs::PermissionsExt;
            p.metadata()
                .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        })
}

fn platform() -> Result<&'static str> {
    let os = match std::env::consts::OS {
        "linux" => "linux",
        "macos" => "darwin",
        other => {
            return fail(format!(
                "sops is not installed and there is no release for {other}"
            ));
        }
    };
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => {
            return fail(format!(
                "sops is not installed and there is no release for {other}"
            ));
        }
    };
    Ok(match (os, arch) {
        ("linux", "amd64") => "linux.amd64",
        ("linux", "arm64") => "linux.arm64",
        ("darwin", "amd64") => "darwin.amd64",
        _ => "darwin.arm64",
    })
}

/// Verifies an existing cached `sops` binary against its pinned SHA-256.
fn verify_cached_bin(bin: &Path, expected_sha256: &str) -> Result<bool> {
    let meta = match std::fs::symlink_metadata(bin) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return fail(format!("cannot inspect {}: {e}", bin.display())),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return fail(format!(
            "{} is not a regular file; remove it and retry",
            bin.display()
        ));
    }
    let bytes = std::fs::read(bin).map_err(|e| format!("cannot read {}: {e}", bin.display()))?;
    if hex::encode(Sha256::digest(&bytes)) != expected_sha256 {
        return fail(format!(
            "cached {} does not match its pinned checksum; remove it and retry",
            bin.display()
        ));
    }
    Ok(true)
}

fn pinned_sum() -> Result<&'static str> {
    let platform = platform()?;
    Ok(SOPS_SUMS
        .iter()
        .find(|(p, _)| *p == platform)
        .map(|(_, s)| *s)
        .expect("pinned"))
}

/// Downloads the pinned sops release into `<root>/.cache/` and checks its SHA-256.
fn download(root: &Path) -> Result<PathBuf> {
    let platform = platform()?;
    let sum = pinned_sum()?;
    let dir = root.join(".cache");
    let bin = dir.join(format!("sops-{SOPS_VERSION}"));
    if verify_cached_bin(&bin, sum)? {
        return Ok(bin);
    }
    std::fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let url = format!(
        "https://github.com/getsops/sops/releases/download/v{SOPS_VERSION}/sops-v{SOPS_VERSION}.{platform}"
    );
    eprintln!("keyko: sops is not installed; downloading sops {SOPS_VERSION}");
    let mut response = crate::http::https_agent()
        .get(&url)
        .call()
        .map_err(|e| format!("cannot download sops: {e}"))?;
    if response.status() != 200 {
        return fail(format!("cannot download sops: HTTP {}", response.status()));
    }
    let body = response
        .body_mut()
        .with_config()
        .limit(200 * 1024 * 1024)
        .read_to_vec()
        .map_err(|e| format!("cannot download sops: {e}"))?;
    if hex::encode(Sha256::digest(&body)) != sum {
        return fail("the downloaded sops does not match its pinned checksum");
    }
    let mut tmp = tempfile::Builder::new()
        .prefix(&format!(".sops-{SOPS_VERSION}."))
        .tempfile_in(&dir)
        .map_err(|e| format!("cannot create temporary file in {}: {e}", dir.display()))?;
    tmp.write_all(&body)
        .and_then(|_| tmp.as_file().sync_all())
        .map_err(|e| format!("cannot write {}: {e}", tmp.path().display()))?;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("cannot set permissions on {}: {e}", tmp.path().display()))?;
    tmp.persist(&bin)
        .map_err(|e| format!("cannot install {}: {}", bin.display(), e.error))?;
    Ok(bin)
}

fn parse_sops_version(output: &str) -> Option<(u32, u32, u32)> {
    let token = output.lines().find_map(|line| {
        let mut words = line.split_whitespace();
        let first = words.next()?;
        if first == "sops" { words.next() } else { None }
    })?;
    let base = token.split('-').next()?;
    let mut parts = base.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

fn sops_version(bin: &Path) -> Option<(u32, u32, u32)> {
    let out = Command::new(bin)
        .args(["--version", "--disable-version-check"])
        .env_remove("KEYKO_PASSPHRASE")
        .env_remove("TIERKEY_PASSPHRASE")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    parse_sops_version(&String::from_utf8_lossy(&out.stdout))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sops_versions() {
        assert_eq!(parse_sops_version("sops 3.13.3\n"), Some((3, 13, 3)));
        assert_eq!(
            parse_sops_version("sops 3.11.0 (latest)\n"),
            Some((3, 11, 0))
        );
        assert_eq!(parse_sops_version("sops 3.12.0-rc.1\n"), Some((3, 12, 0)));
        assert_eq!(parse_sops_version("nope"), None);
        assert_eq!(parse_sops_version("sops 3.13"), None);

        assert!(parse_sops_version("sops 3.13.3").unwrap() >= MIN_SOPS_VERSION);
        assert!(parse_sops_version("sops 3.12.0-rc.1").unwrap() >= MIN_SOPS_VERSION);
        assert!(parse_sops_version("sops 3.11.0").unwrap() < MIN_SOPS_VERSION);
    }

    #[test]
    fn verifies_cached_binary_and_rejects_tampering() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("sops-test");
        assert!(!verify_cached_bin(&bin, "abc").unwrap());

        let bytes = b"fake sops binary";
        std::fs::write(&bin, bytes).unwrap();
        let sum = hex::encode(Sha256::digest(bytes));
        assert!(verify_cached_bin(&bin, &sum).unwrap());

        let err = verify_cached_bin(&bin, &"0".repeat(64)).unwrap_err();
        assert!(err.contains("pinned checksum"), "{err}");

        let link = dir.path().join("sops-link");
        std::os::unix::fs::symlink(&bin, &link).unwrap();
        let err = verify_cached_bin(&link, &sum).unwrap_err();
        assert!(err.contains("not a regular file"), "{err}");
    }

    #[test]
    fn empty_home_is_private_and_cleaned_up() {
        let dir = make_empty_home().unwrap();
        let path = dir.path().to_path_buf();
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        drop(dir);
        assert!(!path.exists());
    }

    #[test]
    fn detects_sops_without_downloading() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let make_fake_sops = |path: &Path, version: &str| {
            let script = format!("#!/bin/sh\necho 'sops {version}'\n");
            std::fs::write(path, script).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
        };

        // Pinned fallback when neither PATH nor cache has sops.
        let dummy_sum = "0".repeat(64);
        let detected = detect_sops_with(None, None, Some(dir.path()), Some(&dummy_sum))
            .unwrap()
            .unwrap();
        assert_eq!(detected.source, "pinned");
        assert_eq!(detected.version, SOPS_VERSION);
        assert!(detected.path.is_none());

        // Older sops on PATH is reported so audit can warn when no cache exists.
        let old_dir = dir.path().join("old-bin");
        std::fs::create_dir_all(&old_dir).unwrap();
        let old_bin = old_dir.join("sops");
        make_fake_sops(&old_bin, "3.11.0");
        let detected = detect_sops_with(
            None,
            Some(old_dir.as_os_str()),
            Some(dir.path()),
            Some(&dummy_sum),
        )
        .unwrap()
        .unwrap();
        assert_eq!(detected.source, "PATH");
        assert_eq!(detected.version, "3.11.0");

        // Platforms without a pinned checksum still succeed when no cached binary exists.
        let detected = detect_sops_with(None, Some(old_dir.as_os_str()), Some(dir.path()), None)
            .unwrap()
            .unwrap();
        assert_eq!(detected.source, "PATH");
        assert_eq!(detected.version, "3.11.0");
        assert_eq!(
            detect_sops_with(None, None, Some(dir.path()), None)
                .unwrap()
                .unwrap()
                .source,
            "pinned"
        );

        // Tampered cached binary is rejected BEFORE executing it.
        let cache_dir = dir.path().join(".cache");
        std::fs::create_dir_all(&cache_dir).unwrap();
        let cached_bin = cache_dir.join(format!("sops-{SOPS_VERSION}"));
        let marker = dir.path().join("pwned");
        let evil = format!(
            "#!/bin/sh\ntouch {}\necho 'sops {SOPS_VERSION}'\n",
            marker.display()
        );
        std::fs::write(&cached_bin, &evil).unwrap();
        std::fs::set_permissions(&cached_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let err = detect_sops_with(
            None,
            Some(old_dir.as_os_str()),
            Some(dir.path()),
            Some(&dummy_sum),
        )
        .unwrap_err();
        assert!(err.contains("pinned checksum"), "{err}");
        assert!(!marker.exists(), "tampered cached sops must never execute");

        // Cached binary also fails closed when this platform has no pinned checksum.
        let err =
            detect_sops_with(None, Some(old_dir.as_os_str()), Some(dir.path()), None).unwrap_err();
        assert!(err.contains("no pinned checksum"), "{err}");
        assert!(
            !marker.exists(),
            "unverifiable cached sops must never execute"
        );

        // Valid checksum-verified cached binary takes precedence over an older PATH binary.
        let good_sum = hex::encode(Sha256::digest(evil.as_bytes()));
        let detected = detect_sops_with(
            None,
            Some(old_dir.as_os_str()),
            Some(dir.path()),
            Some(&good_sum),
        )
        .unwrap()
        .unwrap();
        assert_eq!(detected.source, "cache");
        assert_eq!(detected.version, SOPS_VERSION);

        // Modern sops on PATH wins over cache.
        let new_dir = dir.path().join("new-bin");
        std::fs::create_dir_all(&new_dir).unwrap();
        make_fake_sops(&new_dir.join("sops"), "3.14.0");
        let detected = detect_sops_with(
            None,
            Some(new_dir.as_os_str()),
            Some(dir.path()),
            Some(&good_sum),
        )
        .unwrap()
        .unwrap();
        assert_eq!(detected.source, "PATH");
        assert_eq!(detected.version, "3.14.0");

        // KEYKO_SOPS overrides everything, and an unusable one returns Ok(None).
        let override_bin = dir.path().join("custom-sops");
        make_fake_sops(&override_bin, "3.13.9");
        let detected = detect_sops_with(Some(override_bin), Some(new_dir.as_os_str()), None, None)
            .unwrap()
            .unwrap();
        assert_eq!(detected.source, "KEYKO_SOPS");
        assert_eq!(detected.version, "3.13.9");
        assert!(
            detect_sops_with(Some(dir.path().join("missing")), None, None, None)
                .unwrap()
                .is_none()
        );

        assert!(detect_sops(None).unwrap().is_some());
    }
}
