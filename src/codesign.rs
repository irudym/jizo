//! Code-signature inspection via /usr/bin/codesign.
//!
//! Claimed values (identifier, team) come from `codesign -dv`. They are only *trusted* after
//! `codesign --verify -R <requirement>` succeeds, so a child cannot fake a Team ID with a
//! self-signed certificate or an ad-hoc signature.
use std::{
    collections::HashMap,
    fs::File,
    os::unix::fs::MetadataExt,
    path::Path,
    process::{Command, Stdio},
};

use serde::{Deserialize, Serialize};

/// Absolute path: never rely on $PATH when running as root
const CODESIGN: &str = "usr/bin/codesign";

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SigInfo {
    /// Identifier as written in the signature (may be spoofed unless `verified`).
    pub signing_id: Option<String>,
    /// Team ID as written in the signature (may be spoofed unless `verified`).
    pub team_id: Option<String>,
    /// Signed by Apple as part of the OS (`anchor apple`).
    pub apple_platform: bool,
    /// Signature is valid and chains to Apple (platform, Developer ID or App Store).
    pub verified: bool,
}

impl SigInfo {
    /// The team id, but only if it was verified, allow rules use only these accessors
    pub fn trusted_team(&self) -> Option<&str> {
        if self.verified {
            self.team_id.as_deref()
        } else {
            None
        }
    }

    pub fn trusted_signing_id(&self) -> Option<&str> {
        if self.verified {
            self.signing_id.as_deref()
        } else {
            None
        }
    }
}

/// Parse the `Identifier=` and `TeamIdentifier=` lines of `codesign -dv --verbose=2`
/// (codesign prints them on stderr). Kept separate so it can be unit-tested without a Mac.
pub fn parse_display(out: &str) -> (Option<String>, Option<String>) {
    let mut id = None;
    let mut team = None;

    for line in out.lines() {
        if let Some(v) = line.strip_prefix("Identifier=") {
            id = Some(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("TeamIdentifier=") {
            let v = v.trim();
            if v != "not set" && !v.is_empty() {
                team = Some(v.to_string());
            }
        }
    }
    (id, team)
}

/// True if the file's signature is valid AND satisfies the requirement expression.
fn satisfies(path: &Path, requirements: &str) -> bool {
    Command::new(CODESIGN)
        .arg("--verify")
        .arg("-R=")
        .arg(requirements) // passed as one argument: no shell, no injection
        .arg(path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false) // could not run codesign -> not verified (fail safe)
}

/// Team IDs are exactly 10 alphanumeric characters. Checking this before putting the
/// value into a requirement string prevents a crafted "team" from changing its meaning.
fn valid_team(t: &str) -> bool {
    t.len() == 10 && t.chars().all(|c| c.is_ascii_alphanumeric())
}

/// Inspect a file or .app bundle. Slow (spawns codesign) - callers should cache.
pub fn inspect(path: &Path) -> SigInfo {
    let out = match Command::new(CODESIGN)
        .args(["-dv", "--verbose=2"])
        .arg(path)
        .output()
    {
        Ok(o) => o,
        Err(_) => return SigInfo::default(),
    };
    let (signing_id, team_id) = parse_display(&String::from_utf8_lossy(&out.stderr));
    if signing_id.is_none() {
        return SigInfo::default();
    }

    let mut info = SigInfo {
        signing_id,
        team_id,
        ..Default::default()
    };
    if satisfies(path, "anchor apple") {
        info.apple_platform = true;
        info.verified = true;
    } else if let Some(t) = info.team_id.clone() {
        if valid_team(&t) {
            let req = format!("anchor apple generic and certificate leaf[subject.OU] = \"{t}\"");
            info.verified = satisfies(path, &req);
        }
    }

    info
}

/// Identity of a file on disk. Replacing or modifying a binary always yields a new key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FileKey {
    path: String,
    dev: u64,
    ino: u64,
    size: u64,
    ctime: i64,
    ctime_ns: i64,
}

impl FileKey {
    fn from_file(path: &str) -> Option<Self> {
        let m = std::fs::metadata(path).ok()?;
        Some(Self {
            path: path.to_string(),
            dev: m.dev(),
            ino: m.ino(),
            size: m.size(),
            ctime: m.ctime(),
            ctime_ns: m.ctime_nsec(),
        })
    }
}

/// Remembers `inspect()` results so each binary is checked once, not every 250 ms.
#[derive(Default, Debug)]
pub struct SigCache {
    map: HashMap<FileKey, SigInfo>,
}

impl SigCache {
    pub fn get(&mut self, path: &str) -> SigInfo {
        let Some(key) = FileKey::from_file(path) else {
            return SigInfo::default();
        };
        if let Some(v) = self.map.get(&key) {
            return v.clone();
        }
        if self.map.len() > 5000 {
            self.map.clear(); // crude bound on memory; rebuilding is cheap enough
        }
        let v = inspect(Path::new(path));
        self.map.insert(key, v.clone());
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_developer_id() {
        let s = "Identifier=com.google.Chrome\n\
                 Authority=Developer ID Application: Google LLC (EQHXZ8M8AV)\n\
                 TeamIdentifier=EQHXZ8M8AV\n";
        assert_eq!(
            parse_display(s),
            (Some("com.google.Chrome".into()), Some("EQHXZ8M8AV".into()))
        );
    }

    #[test]
    fn parses_platform_binary() {
        let s = "Identifier=com.apple.Terminal\nPlatform identifier=16\nTeamIdentifier=not set\n";
        assert_eq!(parse_display(s), (Some("com.apple.Terminal".into()), None));
    }

    #[test]
    fn untrusted_values_hidden() {
        let s = SigInfo {
            signing_id: Some("x".into()),
            team_id: Some("EQHXZ8M8AV".into()),
            apple_platform: false,
            verified: false,
        };
        assert_eq!(s.trusted_team(), None);
        assert_eq!(s.trusted_signing_id(), None);
    }
}
