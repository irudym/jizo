//! The enforcement loop. Runs as root under launchd.
use std::{
    collections::{HashMap, HashSet},
    time::{Duration, Instant, SystemTime},
};

use crate::{
    codesign::SigCache,
    config::{self, Config, Mode},
    eventlog::{self, Event},
    policy::{self, Decision},
    procs::{self, uid_for_user},
};
use anyhow::Result;
use serde::{Deserialize, Serialize};

/// Heartbeat written to state.json and read by `jizo status`
#[derive(Debug, Serialize, Deserialize)]
pub struct State {
    pub pid: i32,
    pub started: u64,
    pub last_tick: u64,
    pub mode: Mode,
    pub enabled: bool,
    pub users: Vec<String>,
    pub kills: u64,
    pub config_error: Option<String>,
}

/// THe currently active policy plus derived data
struct Loaded {
    cfg: Config,
    mtime: Option<SystemTime>,
    uids: HashMap<u32, String>, // uid -> user name, resolved once per load
}

fn resolve_users(cfg: &Config) -> HashMap<u32, String> {
    let mut m = HashMap::new();
    for u in &cfg.users {
        match uid_for_user(u) {
            Some(0) => eprintln!("jizo: refusing to manage root"),
            Some(uid) => {
                m.insert(uid, u.clone());
            }
            None => eprintln!("jizo: unknown user {u:?}"),
        }
    }
    m
}

fn mtime(p: &std::path::Path) -> Option<SystemTime> {
    std::fs::metadata(p).and_then(|m| m.modified()).ok()
}

pub fn run() -> Result<()> {
    let cfg_path = config::config_path();
    let events = config::events_path();
    let mut sigs = SigCache::default();
    let mut loaded: Option<Loaded> = None;
    let mut config_error: Option<String> = None;

    let mut logged: HashSet<(i32, u64)> = HashSet::new(); // (pid, start) already logged
    let mut kills: u64 = 0;
    let started = config::now_unix();
    let mut last_state = Instant::now() - Duration::from_secs(60);

    eprintln!("jizo daemon starting, config {}", cfg_path.display());
    loop {
        // 1. (re)load the policy when the file changed
        let mt = mtime(&cfg_path);
        if loaded.as_ref().is_none_or(|l| l.mtime != mt) {
            match Config::load(&cfg_path) {
                Ok(cfg) => {
                    let uids = resolve_users(&cfg);
                    eprintln!(
                        "jizo: policy loaded: mode={:?} users={:?} rules={:?}",
                        cfg.mode, cfg.users, cfg.rules
                    );
                    loaded = Some(Loaded { cfg, mtime: mt, uids });
                    config_error = None;
                    logged.clear();
                }
                Err(e) => {
                    let msg = format!("{e:#}");
                    if config_error.as_deref() != Some(&msg) {
                        eprintln!("jizo: config error (keeping previous policy): {msg}");
                    }
                    config_error = Some(msg);
                    if let Some(l) = loaded.as_mut() {
                        l.mtime = mt; // don't reparse the same brocken file every tick
                    }
                }
            }
        }

        //2. scan and enforce
        let poll = loaded.as_ref().map_or(1000, |l| l.cfg.poll_ms);
        if let Some(l) = loaded.as_ref().filter(|l| l.cfg.enabled && !l.uids.is_empty()) {
            let now = config::now_unix();
            for p in procs::list() {
                // Only the child's processes: everything else is none of our business
                let Some(user) = l.uids.get(&p.ruid).or_else(|| l.uids.get(&p.euid)) else {
                    continue;
                };
                let sig = sigs.get(&p.path);
                if let Decision::Deny(reason) = policy::decide(&l.cfg, &p.path, &sig, now) {
                    let enforce = l.cfg.mode == Mode::Enforce;
                    if enforce && procs::kill(p.pid) {
                        kills += 1;
                    }
                    if logged.insert((p.pid, p.start)) {
                        let ev = Event {
                            ts: now,
                            user: user.clone(),
                            pid: p.pid,
                            path: p.path.clone(),
                            signing_id: sig.signing_id.clone(),
                            team_id: sig.team_id.clone(),
                            veriefied: sig.verified,
                            action: if enforce { "killed" } else { "would_kill" }.into(),
                            reason,
                        };
                        if let Err(e) = eventlog::append(&events, &ev) {
                            eprintln!("jizo: cannot write event log: {e}");
                        }
                    }
                }
            }
        }
        if logged.len() > 20_000 {
            logged.clear(); // bound memory
        }

        // 3. heartbeat every 5 seconds
        if last_state.elapsed() >= Duration::from_secs(5) {
            last_state = Instant::now();
            let st = State {
                pid: std::process::id().cast_signed(),
                started,
                last_tick: config::now_unix(),
                mode: loaded.as_ref().map_or(Mode::Audit, |l| l.cfg.mode),
                enabled: loaded.as_ref().is_some_and(|l| l.cfg.enabled),
                users: loaded
                    .as_ref()
                    .map_or(vec![], |l| l.uids.values().cloned().collect()),
                kills,
                config_error: config_error.clone(),
            };
            let _ = std::fs::create_dir_all(config::data_dir());
            let tmp = config::data_dir().join(".state.tmp");
            if std::fs::write(&tmp, serde_json::to_vec_pretty(&st)?).is_ok() {
                let _ = std::fs::rename(&tmp, config::state_path());
            }
        }

        std::thread::sleep(Duration::from_millis(poll));
    }
}
