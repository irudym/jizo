//! Policy configuration stored as TOML in a root-owned file.
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    fmt::Display,
    fs,
    io::Write,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

/// production locations. Both are only writable by admins/root
pub const DATA_DIR: &str = "/Library/Application Support/jizo";
pub const LOG_DIR: &str = "/Library/Logs/jizo";

// Each path can be overridden with an environment variable, so tests and
// development runs never touch the real system folders.
pub fn data_dir() -> PathBuf {
    std::env::var_os("JIZO_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DATA_DIR))
}

pub fn log_dir() -> PathBuf {
    std::env::var_os("JIZO_LOG_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(LOG_DIR))
}

pub fn config_path() -> PathBuf {
    data_dir().join("config.toml")
}

pub fn state_path() -> PathBuf {
    data_dir().join("state.json")
}

pub fn events_path() -> PathBuf {
    log_dir().join("events.jsonl")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Log what would be blocked, kill nothing, always start here.
    Audit,
    /// Kill processes that are not allowed
    Enforce,
}

impl Mode {
    pub fn to_string(&self) -> String {
        match self {
            Mode::Audit => "Audit".to_string(),
            Mode::Enforce => "Enforce".to_string(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Allow,
    Deny,
}

impl Action {
    pub fn to_string(&self) -> String {
        match self {
            Action::Allow => "allow".to_string(),
            Action::Deny => "deny".to_string(),
        }
    }
}

/// How a rule identifies a program. `clap::ValueEnum`lest the CLI accept
/// `--by team-id' etc. directly
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
#[value(rename_all = "kebab-case")]
pub enum Kind {
    /// Apple dev team ID
    TeamId,
    /// code-signing identifier
    SigningId,
    /// Absolute path prefix
    Path,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Rule {
    pub action: Action,
    pub kind: Kind,
    pub value: String,
    /// app name and so on
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    /// Unix timestamp after which the rule is ignored
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<u64>,
}

impl Rule {
    /// A rule without `expires`is permanent
    pub fn is_active(&self, now: u64) -> bool {
        self.expires.is_none_or(|e| now < e)
    }

    /// short text for a rule, used as the decision reason
    pub fn describe(&self) -> String {
        let kind = match self.kind {
            Kind::TeamId => "team-id",
            Kind::SigningId => "signing-id",
            Kind::Path => "path",
        };
        let act = match self.action {
            Action::Allow => "allow",
            Action::Deny => "deny",
        };
        format!("{act} {kind} {}", self.value)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Config {
    /// Master switch, when false the daemon idles (emergency off-button)
    pub enabled: bool,
    pub mode: Mode,
    /// Short user names the policy applies to, Never list an admin here
    pub users: Vec<String>,
    /// scan interval in milliseconds
    pub poll_ms: u64,
    /// Allow everything Apple ships as part of macOS (Finder, Dock, Safari, helpers),
    /// except what deny rules block. Without this the child's session cannot work.
    pub allow_apple_platform: bool,
    /// In TOML each rule is written as a ``[[rule]]` table
    #[serde(default, rename = "rule")]
    pub rules: Vec<Rule>,
}

impl Default for Config {
    /// a safe startong point: audit mode, any deny rules for Apple tools that can run
    /// arbitrary code (they would otherwise be allowed as "Apple platform" binaries)
    fn default() -> Self {
        let rule = |action, kind, v: &str, c: &str| Rule {
            action,
            kind,
            value: v.into(),
            comment: Some(c.into()),
            expires: None,
        };
        use Action::Deny;
        Config {
            enabled: true,
            mode: Mode::Audit,
            users: vec![],
            poll_ms: 250,
            allow_apple_platform: true,
            rules: vec![
                rule(
                    Deny,
                    Kind::SigningId,
                    "com.apple.Terminal",
                    "Terminal can run anything",
                ),
                rule(Deny, Kind::SigningId, "com.apple.ScriptEditor2", "Script Editor"),
                rule(Deny, Kind::SigningId, "com.apple.Automator", "Automator"),
                rule(
                    Deny,
                    Kind::SigningId,
                    "com.apple.shortcuts",
                    "Shortcuts can run scripts",
                ),
                rule(Deny, Kind::Path, "/usr/bin/osascript", "AppleScript runner"),
                rule(
                    Deny,
                    Kind::Path,
                    "/Library/Developer/",
                    "Command Line Tools / compilers",
                ),
                rule(Deny, Kind::Path, "/Applications/Xcode.app/", "Xcode toolchain"),
            ],
        }
    }
}

impl Config {
    /// read and validate
    pub fn load(path: &Path) -> Result<Config> {
        let text = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let cfg: Config = toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Reject values that would make the daemon misbehave
    pub fn validate(&self) -> Result<()> {
        anyhow::ensure!(
            (50..=10_000).contains(&self.poll_ms),
            "poll_ms must be 50..10 000"
        );
        for r in &self.rules {
            anyhow::ensure!(!r.value.trim().is_empty(), "rule with empty value");
            if r.kind == Kind::Path {
                anyhow::ensure!(
                    r.value.starts_with('/'),
                    "path rule must be absolute: {}",
                    r.value
                );
            }
        }
        Ok(())
    }

    /// Atomic write with root-only permissions (file 0600, folder 0700)
    pub fn save(&self, path: &Path) -> Result<()> {
        self.validate()?;
        let dir = path.parent().context("config path has no parent")?;
        fs::create_dir_all(dir)?;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
        let tmp = dir.join(".config.toml.tmp");
        let text = toml::to_string_pretty(self)?;
        {
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)?;
            f.write_all(b"# jizo policy - edit with `sudo jizo ... `\n")?;
            f.write_all(text.as_bytes())?;
            f.sync_all()?;
        }
        fs::rename(&tmp, path)?;
        Ok(())
    }

    /// Drop rule whose `expires` is in the past, return how many were removed
    pub fn prune_expired(&mut self, now: u64) -> usize {
        let before = self.rules.len();
        self.rules.retain(|r| r.is_active(now));
        before - self.rules.len()
    }
}

/// Current time as Unix seconds
pub fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("config.toml");
        let mut c = Config::default();
        c.users.push("leo".into());
        c.save(&p).unwrap();
        let mode = fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(Config::load(&p).unwrap(), c);
    }

    #[test]
    fn prune_removes_only_expired() {
        let mut c = Config::default();
        let n = c.rules.len();
        c.rules.push(Rule {
            action: Action::Allow,
            kind: Kind::TeamId,
            value: "X".into(),
            comment: None,
            expires: Some(10),
        });
        assert_eq!(c.prune_expired(20), 1);
        assert_eq!(c.rules.len(), n);
    }
}
