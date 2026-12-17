use anyhow::{Context, Result, bail, ensure};
use std::{collections::BTreeMap, path::Path};

mod codesign;
mod config;
mod daemon;
mod eventlog;
mod install;
mod policy;
mod procs;

use clap::{Args, Parser, Subcommand};

use crate::config::{Action, Config, Kind, Mode, Rule};

#[derive(Parser)]
#[command(
    name = "jizo",
    version,
    about = "Allowlist app blocker for a child's macOS account"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

/// Each varian is a subcommand;
#[derive(Subcommand)]
enum Cmd {
    /// Show information about this application
    About,
    /// Create the policy file (audit mode) for the given account(s)
    Init {
        #[arg(long = "user", required = true)]
        users: Vec<String>,
        #[arg(long)]
        force: bool,
    },
    /// Show the current configuration
    Config,
    /// Install the binary to /usr/local/bin and start the launchd daemon.
    Install,
    /// Stop the daemon and remove binary and launchd plist (policy and logs are kept).
    Uninstall,
    /// Show daemon and policy status.
    Status,
    /// Switch between audit (log only) and enforce (kill) mode.
    Mode { mode: ModeArg },
    /// Turn enforcement on.
    Enable,
    /// Turn enforcement off (daemon keeps running, does nothing).
    Disable,
    /// Manage which accounts are restricted.
    User {
        #[command(subcommand)]
        cmd: UserCmd,
    },
    /// Add an allow rule.
    Allow(RuleArgs),
    /// Add a deny rule (beats allow rule)
    Deny(RuleArgs),
    /// Temporarily allow something, e.g. `jizo unlock /Applications/Minecraft.app --for 1h`.
    Unlock {
        #[command(flatten)]
        rule: RuleArgs,
        /// Duration like 30m, 2h, 1d.
        #[arg(long = "for", value_name = "DURATION")]
        duration: String,
    },
    /// List rules with their numbers.
    List,
    /// Remove a rule by number (see `list`).
    Remove { number: usize },
    /// Show blocked / would-be-blocked launches.
    Log {
        #[arg(short, default_value_t = 30)]
        n: usize,
    },
    /// Suggest allow rules from the event log (run after some days in audit mode).
    Learn {
        /// Only consider events newer than this (e.g. 7d).
        #[arg(long, default_value = "7d")]
        since: String,
        /// Add all suggestions as allow rules.
        #[arg(long)]
        apply: bool,
    },
    /// Show signature info and the decision for a file or .app.
    Check { path: String },
    /// Run the enforcement loop (used by launchd).
    #[command(hide = true)]
    Daemon,
}

#[derive(Subcommand)]
enum UserCmd {
    Add { name: String },
    Remove { name: String },
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum ModeArg {
    Audit,
    Enforce,
}

/// Shared by allow / deny / unlock
#[derive(Args, Clone)]
struct RuleArgs {
    /// Path to an .app bundles or executable. Its signature decides the rule.
    target: Option<String>,
    /// How to identify the target (default: team-id if signed by a developer,
    /// otherwise signing-id, otherwise path).
    #[arg(long)]
    by: Option<Kind>,
    /// Raw Team ID instead of a path.
    #[arg(long, conflicts_with_all = ["target", "signing_id", "path"])]
    team_id: Option<String>,
    /// Raw Signing ID instead of path (trailing * = prefix).
    #[arg(long, conflicts_with_all = ["target", "team_id", "path"])]
    signing_id: Option<String>,
    /// Raw path prefix
    #[arg(long, conflicts_with_all = ["target", "team_id", "signing_id"])]
    path: Option<String>,
    #[arg(long)]
    comment: Option<String>,
}

//-----------
// Helpers
// ----------

/// Refuse to run admin commands without root (clear message instead of "permission denied").
/// Setting JIZO_DATA_DIR (developments/test) skips the check
fn require_root() -> Result<()> {
    if std::env::var_os("JIZO_DATA_DIR").is_some() {
        return Ok(());
    }
    if rustix::process::geteuid().as_raw() != 0 {
        bail!("this command needs administrator rights - run it with sudo");
    }
    Ok(())
}

fn load() -> Result<Config> {
    require_root()?;
    Config::load(&config::config_path()).context("no policy set up yet? Run `sudo jizo init --user <child>`")
}

/// Every save also drops expired unlocks, so the file does not grow forever
fn save(mut cfg: Config) -> Result<()> {
    cfg.prune_expired(config::now_unix());
    cfg.save(&config::config_path())
}

/// "30m" -> 1800. a bare number means minutes
fn parse_duration(s: &str) -> Result<u64> {
    let s = s.trim();
    let (num, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len()));
    let n: u64 = num.parse().with_context(|| format!("bad duration {s:?}"))?;
    let mult = match unit {
        "s" => 1,
        "m" | "" => 60,
        "h" => 3600,
        "d" => 86400,
        _ => bail!("bad duration unit in {s:?} (use s, m, h, d"),
    };
    Ok(n * mult)
}

/// "5m ago" style timestamps for log output
fn fmt_time(ts: u64) -> String {
    let ago = config::now_unix().saturating_sub(ts);
    match ago {
        0..=59 => format!("{ago}s ago"),
        60..=3599 => format!("{}m ago", ago / 60),
        3600..=86399 => format!("{}h ago", ago / 3600),
        _ => format!("{}d ago", ago / 86400),
    }
}

/// `/Applications/Foo.app/Contents/MacOS/Foo` -> `/Applications/Foo.app`
fn bundle_root(path: &str) -> Option<&str> {
    path.find(".app/").map(|i| &path[..i + 4])
}

fn flag_for(kind: Kind) -> &'static str {
    match kind {
        Kind::TeamId => "--team-id",
        Kind::SigningId => "--signing-id",
        Kind::Path => "--path",
    }
}

/// Turn CLI arguments into a Rule. With a path, the signature picks the best rule kind
fn build_rule(action: Action, a: &RuleArgs, expires: Option<u64>) -> Result<Rule> {
    let mk = |kind, value: String, comment: Option<String>| Rule {
        action,
        kind,
        value,
        comment,
        expires,
    };
    if let Some(v) = &a.team_id {
        return Ok(mk(Kind::TeamId, v.to_uppercase(), a.comment.clone()));
    }
    if let Some(v) = &a.signing_id {
        return Ok(mk(Kind::SigningId, v.clone(), a.comment.clone()));
    }
    if let Some(v) = &a.path {
        return Ok(mk(Kind::Path, v.clone(), a.comment.clone()));
    }
    let Some(target) = &a.target else {
        bail!("give a path (e.g. /Applications/Foo.app) or --team-id / --signing-id / --path")
    };

    let p = Path::new(target);
    ensure!(p.exists(), "{target} does not exist");
    let abs = std::fs::canonicalize(p)?
        .to_string_lossy()
        .trim_end_matches('/')
        .to_string();
    let sig = codesign::inspect(Path::new(&abs));
    let comment = a
        .comment
        .clone()
        .or_else(|| Some(Path::new(&abs).file_name()?.to_string_lossy().into_owned()));

    // Same asymmetry as policy.rs: deny may use claimed identities, allow needs verified ones
    let deny = action == Action::Deny;
    let team = if deny {
        sig.team_id.clone()
    } else {
        sig.trusted_team().map(str::to_string)
    };
    let sid = if deny {
        sig.signing_id.clone()
    } else {
        sig.trusted_signing_id().map(str::to_string)
    };
    let kind = a.by.unwrap_or(if team.is_some() && !sig.apple_platform {
        Kind::TeamId
    } else if sid.is_some() {
        Kind::SigningId
    } else {
        Kind::Path
    });
    let value = match kind {
        Kind::TeamId => team.context("target has no (valid) Team ID")?,
        Kind::SigningId => sid.context("target has no (valid) signature")?,
        Kind::Path => {
            if !deny {
                eprintln!(
                    "warning: {abs} is not validity signed; allowing it by path. Make sure the child cannot write to that folder."
                );
            }
            abs.clone()
        }
    };
    if kind == Kind::TeamId && !deny {
        eprintln!(
            "note: Team ID {value} allows every app from that developer. Use --by signing-id to be narrower."
        );
    }
    Ok(mk(kind, value, comment))
}

fn print_rule(i: usize, r: &Rule) {
    let act = &r.action.to_string();

    let kind = match r.kind {
        Kind::TeamId => "team-id   ",
        Kind::SigningId => "signing-id",
        Kind::Path => "path      ",
    };
    let comment = r
        .comment
        .as_ref()
        .map(|c| format!("   # {c}"))
        .unwrap_or_default();
    let exp = r
        .expires
        .map(|e| {
            format!(
                "   [expires in {}m]",
                e.saturating_sub(config::now_unix()).div_ceil(60)
            )
        })
        .unwrap_or_default();
    println!("{i:>3}   {act}   {kind} {}{comment}{exp}", r.value);
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match &cli.cmd {
        Cmd::About => {
            println!(
                "Jizo is an important bodhisattva (a revered Buddhist figure on the path to enlightenment)
in Mahayana Buddhism, and a particularly important one to Japan. Seen as the protector
of children and especially children who die before their parents, Jizo is the chief
bodhisattva who leads their souls to the afterlife and then to reincarnation, an act of
supreme compassion. He is known for his many statues in Japan."
            );
            Ok(())
        }
        Cmd::Daemon => {
            require_root()?;
            daemon::run()
        }
        Cmd::Init { users, force } => {
            require_root()?;
            let p = config::config_path();
            if p.exists() && !force {
                bail!("{} already exists (use --force to overwrite", p.display());
            }
            for u in users {
                match procs::uid_for_user(u) {
                    None => bail!("no such user: {}", u),
                    Some(0) => bail!("refusing to restrict root"),
                    _ => {}
                }
            }
            save(Config {
                users: users.clone(),
                ..Config::default()
            })?;
            println!("Created {} in AUDIT mode.", p.display());
            println!(
                "Next: `sudo jizo install`; let the child use the Mac for a few days, then `sudo jizo learn`",
            );
            Ok(())
        }
        Cmd::Install => {
            require_root()?;
            install::install()?;
            println!("Daemon installed and started ({})", install::LABEL);
            if config::config_path().exists() {
                println!("No policy yet: run `sudo jizo init --user <child>`.");
            }
            Ok(())
        }
        Cmd::Uninstall => {
            require_root()?;
            install::uninstall()?;
            println!(
                "Daemon stopped and removed. Policy kept in {}.",
                config::data_dir().display()
            );
            Ok(())
        }
        Cmd::Status => {
            let cfg = load()?;
            println!("policy:   {}", config::config_path().display());
            println!("enabled:  {}", cfg.enabled);
            println!("mode:     {:?}", cfg.mode);
            println!("users:    {}", cfg.users.join(", "));
            println!("rules:    {}", cfg.rules.len());
            #[cfg(target_os = "macos")]
            println!(
                "launchd:  {}",
                if install::is_loaded() {
                    "loaded"
                } else {
                    "NOT loaded"
                }
            );
            let state = std::fs::read(config::state_path())
                .ok()
                .and_then(|b| serde_json::from_slice::<daemon::State>(&b).ok());
            match state {
                Some(st) => {
                    let stale = config::now_unix().saturating_sub(st.last_tick) > 30;
                    println!(
                        "daemon:   pid {} - last heartbeat {}{} - {} kills since start",
                        st.pid,
                        fmt_time(st.last_tick),
                        if stale {
                            " (STALE - daemon not running?)"
                        } else {
                            ""
                        },
                        st.kills
                    );
                    if let Some(e) = st.config_error {
                        println!("WARNING: daemon reports config error: {e}");
                    }
                }
                None => println!("daemon:   no heartbeat found"),
            }
            Ok(())
        }
        Cmd::Mode { mode } => {
            let mut cfg = load()?;
            cfg.mode = match mode {
                ModeArg::Audit => Mode::Audit,
                ModeArg::Enforce => Mode::Enforce,
            };
            save(cfg)?;
            println!("Mode set. The daemon picks it up within a second.");
            Ok(())
        }
        Cmd::Enable | Cmd::Disable => {
            let on = matches!(cli.cmd, Cmd::Enable);
            let mut cfg = load()?;
            cfg.enabled = on;
            save(cfg)?;
            println!("{}", if on { "Enabled." } else { "Disabled." });
            Ok(())
        }
        Cmd::User { cmd } => {
            let mut cfg = load()?;
            match cmd {
                UserCmd::Add { name } => {
                    match procs::uid_for_user(name) {
                        None => bail!("no such user: {name}"),
                        Some(0) => bail!("refusing to restrict root"),
                        _ => {}
                    }
                    if !cfg.users.contains(name) {
                        cfg.users.push(name.clone());
                    }
                }
                UserCmd::Remove { name } => cfg.users.retain(|u| u != name),
            }
            println!("Users: {}", cfg.users.join(", "));
            save(cfg)
        }
        Cmd::Allow(a) | Cmd::Deny(a) => {
            let action = if matches!(cli.cmd, Cmd::Allow(_)) {
                Action::Allow
            } else {
                Action::Deny
            };
            let mut cfg = load()?;
            let r = build_rule(action, a, None)?;
            let exists = cfg.rules.iter().any(|x| {
                x.action == r.action && x.kind == r.kind && x.value == r.value && x.expires.is_none()
            });
            if exists {
                println!("Rule already exists.");
                return Ok(());
            }
            print_rule(cfg.rules.len() + 1, &r);
            cfg.rules.push(r);
            save(cfg)
        }
        Cmd::Unlock { rule, duration } => {
            let secs = parse_duration(duration)?;
            let mut cfg = load()?;
            let r = build_rule(Action::Allow, rule, Some(config::now_unix() + secs))?;
            print_rule(cfg.rules.len() + 1, &r);
            cfg.rules.push(r);
            save(cfg)
        }
        Cmd::List => {
            let cfg = load()?;
            let now = config::now_unix();
            for (i, r) in cfg.rules.iter().enumerate().filter(|(_, r)| r.is_active(now)) {
                print_rule(i + 1, r);
            }
            if cfg.allow_apple_platform {
                println!("  *   allow  apple platform binaries (built-in default)");
            }
            println!("  *   deny   everything else");
            Ok(())
        }
        Cmd::Remove { number } => {
            let mut cfg = load()?;
            ensure!(
                *number >= 1 && *number <= cfg.rules.len(),
                "no such rule #{number}"
            );
            let r = cfg.rules.remove(number - 1);
            print!("Removed: ");
            print_rule(*number, &r);
            save(cfg)
        }
        Cmd::Log { n } => {
            require_root()?;
            let evs = eventlog::read_all(&config::events_path());
            for e in evs.iter().rev().take(*n).rev() {
                println!(
                    "{:>8}  {:<10}  {:<6} {}  [{}]",
                    fmt_time(e.ts),
                    e.action,
                    e.user,
                    e.path,
                    e.reason
                );
            }
            Ok(())
        }
        Cmd::Check { path } => {
            // Works without root: uses defaults if the policy is not readable
            let cfg = Config::load(&config::config_path()).unwrap_or_default();
            let abs = std::fs::canonicalize(path)?.to_string_lossy().into_owned();
            let sig = codesign::inspect(Path::new(&abs));
            println!("path:        {abs}");
            println!("signing id:  {}", sig.signing_id.as_deref().unwrap_or("-"));
            println!("team id:     {}", sig.team_id.as_deref().unwrap_or("-"));
            println!("apple os:    {}", sig.apple_platform);
            println!("verified     {}", sig.verified);
            let d = policy::decide(&cfg, &abs, &sig, config::now_unix());
            println!(
                "decision:    {} ({})",
                if d.is_allow() { "ALLOW" } else { "DENY" },
                d.reason()
            );
            Ok(())
        }
        Cmd::Learn { since, apply } => {
            let mut cfg = load()?;
            let cutoff = config::now_unix().saturating_sub(parse_duration(since)?);
            // (kind, value) -> (example path, count). BTreeMap keeps output sorted
            let mut sugg: BTreeMap<(String, String), (Kind, String, usize)> = BTreeMap::new();
            let events = eventlog::read_all(&config::events_path());
            // Only "not on allowlist" events: things a deny rule blocked on purpose are skipped
            for e in events
                .into_iter()
                .filter(|e| e.ts >= cutoff && e.reason == "not on allowlist")
            {
                let (kind, value) = match (&e.team_id, &e.signing_id, e.veriefied) {
                    (Some(t), _, true) => (Kind::TeamId, t.clone()),
                    (None, Some(s), true) => (Kind::SigningId, s.clone()),
                    _ => (Kind::Path, bundle_root(&e.path).unwrap_or(&e.path).to_string()),
                };
                let entry = sugg
                    .entry((format!("{kind:?}"), value))
                    .or_insert((kind, e.path.clone(), 0));
                entry.2 += 1;
            }
            if sugg.is_empty() {
                println!("Nothing was blocked in period: {since}");
                return Ok(());
            }
            let mut added = 0;
            for ((_, value), (kind, example, count)) in &sugg {
                let name = bundle_root(example).unwrap_or(example);
                println!(
                    "{count:>5}x  sudo jizo allow {} '{value}'    # {name}",
                    flag_for(*kind)
                );
                if *apply && !cfg.rules.iter().any(|r| r.kind == *kind && r.value == *value) {
                    cfg.rules.push(Rule {
                        action: Action::Allow,
                        kind: *kind,
                        value: value.clone(),
                        comment: Path::new(name)
                            .file_name()
                            .map(|f| f.to_string_lossy().into_owned()),
                        expires: None,
                    });
                    added += 1;
                }
            }
            if *apply {
                save(cfg)?;
                println!("Added {added} allow rules.");
            } else {
                println!("\nReview, then run single commands above, or `sudo jizo learn -- apply` to add all")
            }

            Ok(())
        }
        Cmd::Config => {
            let cfg = load()?;
            println!(
                "enabled:               {}",
                if cfg.enabled { "YES" } else { "NO" }
            );
            println!("mode:                  {}", cfg.mode.to_string());
            println!("polls in ms:           {}", cfg.poll_ms);
            println!(
                "allow apple platform:  {}",
                if cfg.allow_apple_platform { "YES" } else { "NO" }
            );
            println!("users:                 [{}]", cfg.users.join(", "));
            println!("Rules:                 {}", cfg.rules.len());
            for (i, r) in cfg.rules.iter().enumerate() {
                print_rule(i + 1, r);
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(parse_duration("30m").unwrap(), 1800);
        assert_eq!(parse_duration("2h").unwrap(), 7200);
        assert_eq!(parse_duration("1d").unwrap(), 86400);
        assert_eq!(parse_duration("15").unwrap(), 900);
        assert!(parse_duration("5y").is_err());
    }

    #[test]
    fn bundle() {
        assert_eq!(
            bundle_root("/Applications/Foo.app/Contents/MacOS/Foo"),
            Some("/Applications/Foo.app")
        );
        assert_eq!(bundle_root("/usr/bin/true"), None);
    }

    /// clap's own consistency check: catches typos in attribute names at test time.
    #[test]
    fn cli_definition_is_valid() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }
}
