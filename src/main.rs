use anyhow::Result;

mod codesign;
mod config;
mod daemon;
mod eventlog;
mod install;
mod policy;
mod procs;

#[allow(dead_code)]

fn main() -> Result<()> {
    let cfg = config::Config {
        users: vec!["mischa".into()],
        ..Default::default()
    };
    cfg.save(&config::config_path())?;
    daemon::run()
}
