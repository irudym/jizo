//! Pure allow/deny decision. No I/O, fully unit-tested.

use std::fmt::format;

use crate::{
    codesign::SigInfo,
    config::{Action, Config, Kind, Rule},
};

/// The outcome plus a human-readable reason
#[derive(Debug, Clone, PartialEq)]
pub enum Decision {
    Allow(String),
    Deny(String),
}

impl Decision {
    pub fn is_allow(&self) -> bool {
        matches!(self, Decision::Allow(_))
    }

    pub fn reason(&self) -> &str {
        match self {
            Decision::Allow(r) | Decision::Deny(r) => r,
        }
    }
}

fn sid_match(pattern: &str, id: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) => id.starts_with(prefix),
        None => pattern == id,
    }
}

/// folder-aware prefix match
fn path_match(prefix: &str, path: &str) -> bool {
    if prefix.ends_with('/') {
        path.starts_with(prefix)
    } else {
        path == prefix || path.starts_with(&format!("{prefix}/"))
    }
}

/// Does `rule` match this program?
fn matches(rule: &Rule, path: &str, sig: &SigInfo) -> bool {
    let deny = rule.action == Action::Deny;

    match rule.kind {
        Kind::Path => path_match(&rule.value, path),
        Kind::TeamId => {
            let team = if deny {
                sig.team_id.as_deref()
            } else {
                sig.trusted_team()
            };
            team.is_some_and(|t| t.eq_ignore_ascii_case(&rule.value))
        }
        Kind::SigningId => {
            let id = if deny {
                sig.signing_id.as_deref()
            } else {
                sig.trusted_signing_id()
            };
            id.is_some_and(|id| sid_match(&rule.value, id))
        }
    }
}

/// Order: temporary allow > deny rules > allow rules > Apple platform default > default deny
pub fn decide(cfg: &Config, path: &str, sig: &SigInfo, now: u64) -> Decision {
    // A closure so we can iterate the active rules several times
    let active = || cfg.rules.iter().filter(|r| r.is_active(now));

    // 1. temporary unlocks beat permanent denies for the same program
    if let Some(r) =
        active().find(|r| r.action == Action::Allow && r.expires.is_some() && matches(r, path, sig))
    {
        return Decision::Allow(format!("temporary {}", r.describe()));
    }

    // 2. deny rules
    if let Some(r) = active().find(|r| r.action == Action::Deny && matches(r, path, sig)) {
        return Decision::Deny(r.describe());
    }

    // 3. allow rules
    if let Some(r) = active().find(|r| r.action == Action::Allow && matches(r, path, sig)) {
        return Decision::Allow(r.describe());
    }

    // 4. macOS itself
    if cfg.allow_apple_platform && sig.apple_platform && sig.verified {
        return Decision::Allow("apple platform binary".into());
    }
    //
    // 5. default deny: this is what makes it a whitelist
    Decision::Deny("not on allowlist".into())
}

#[cfg(test)]
mod tests {
    use crate::config::Config;

    use super::*;

    // small helpers to keep the code of each test readable
    fn cfg(rules: Vec<Rule>) -> Config {
        Config {
            rules,
            ..Config::default()
        }
    }

    fn rule(action: Action, kind: Kind, v: &str) -> Rule {
        Rule {
            action,
            kind,
            value: v.into(),
            comment: None,
            expires: None,
        }
    }

    fn apple(id: &str) -> SigInfo {
        SigInfo {
            signing_id: Some(id.into()),
            team_id: None,
            apple_platform: true,
            verified: true,
        }
    }

    fn dev(id: &str, team: &str, verified: bool) -> SigInfo {
        SigInfo {
            signing_id: Some(id.into()),
            team_id: Some(team.into()),
            apple_platform: false,
            verified,
        }
    }

    #[test]
    fn apple_allowed_but_terminal_denied() {
        let c = Config::default();
        let finder = "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder";
        assert!(decide(&c, finder, &apple("com.apple.finder"), 0).is_allow());
        let term = "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal";

        let term = "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal";
        assert!(!decide(&c, term, &apple("com.apple.Terminal"), 0).is_allow());
        assert!(!decide(&c, "/usr/bin/osascript", &apple("com.apple.osascript"), 0).is_allow());
    }

    #[test]
    fn unknown_third_party_denied() {
        let c = Config::default();
        let steam = dev("com.valvesoftware.steam", "MXGJJ98X76", true);
        let d = decide(&c, "/Applications/Steam.app/Contents/MacOS/steam_osx", &steam, 0);
        assert_eq!(d, Decision::Deny("not on allowlist".into()));
    }

    #[test]
    fn team_allow_requires_verification() {
        let c = cfg(vec![rule(Action::Allow, Kind::TeamId, "EQHXZ8M8AV")]);
        let p = "/Users/leo/Downloads/fake";
        assert!(decide(&c, p, &dev("com.google.Chrome", "EQHXZ8M8AV", true), 0).is_allow());
        // Same claimed team, but the signature did not verify -> forged -> denied.
        assert!(!decide(&c, p, &dev("com.google.Chrome", "EQHXZ8M8AV", false), 0).is_allow());
    }

    #[test]
    fn deny_beats_allow_and_matches_unverified() {
        let c = cfg(vec![
            rule(Action::Allow, Kind::TeamId, "EQHXZ8M8AV"),
            rule(Action::Deny, Kind::SigningId, "com.google.Chrome*"),
        ]);
        assert!(!decide(&c, "/x", &dev("com.google.Chrome.helper", "EQHXZ8M8AV", true), 0).is_allow());
        assert!(!decide(&c, "/x", &dev("com.google.Chrome", "EQHXZ8M8AV", false), 0).is_allow());
    }

    #[test]
    fn temporary_unlock_overrides_deny_until_expiry() {
        let mut unlock = rule(Action::Allow, Kind::SigningId, "com.apple.Terminal");
        unlock.expires = Some(100);
        let mut c = Config::default();
        c.rules.push(unlock);
        let t = apple("com.apple.Terminal");
        assert!(decide(&c, "/t", &t, 50).is_allow()); // before expiry
        assert!(!decide(&c, "/t", &t, 150).is_allow()); // after expiry
    }

    #[test]
    fn path_prefix_semantics() {
        assert!(path_match(
            "/Applications/Foo.app",
            "/Applications/Foo.app/Contents/MacOS/Foo"
        ));
        assert!(!path_match(
            "/Applications/Foo.app",
            "/Applications/Foo.app.evil/x"
        ));
        assert!(path_match(
            "/Library/Developer/",
            "/Library/Developer/CommandLineTools/usr/bin/clang"
        ));
    }
}
