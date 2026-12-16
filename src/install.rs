//! launchd integration: install / uninstall / status.

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Command, Stdio},
};

use anyhow::{Context, Result, ensure};

pub const LABEL: &str = "com.jizo.daemon";
pub const PLIST: &str = "/Library/LaunchDaemons/com.jizo.daemon.plist";
pub const BIN: &str = "/usr/local/bin/jizo";

/// The launchd job description
fn plist() -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
            <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
            <plist version="1.0">
                <dict>
                    <key>Label</key><string>{LABEL}</string>
                    <key>ProgramArguments</key>
                    <array><string>{BIN}</string><string>daemon</string></array>
                    <key>RunAtLoad</key><true/>
                    <key>KeepAlive</key><true/>
                    <key>ProcessType</key><string>Interactive</string>
                    <key>StandardErrorPath</key><string>/Library/Logs/kidlock/daemon.log</string>
                    <key>StandardOutPath</key><string>/Library/Logs/kidlock/daemon.log</string>
                </dict>
            </plist>
"#
    )
}

fn launchctl(args: &[&str]) -> bool {
    Command::new("/bin/launchctl")
        .args(args)
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// in the job loaded in the system domain?
pub fn is_loaded() -> bool {
    Command::new("/bin/launchctl")
        .args(["print", &format!("system/{LABEL}")])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn stop() {
    if is_loaded() {
        launchctl(&["bootout", &format!("system/{LABEL}")]);
    }
}

pub fn install() -> Result<()> {
    // 1. copy to /usr/local/bin (atomically)
    let me = std::env::current_exe().context("locating current executable")?;
    fs::create_dir_all("/usr/local/bin")?;
    if me != Path::new(BIN) {
        //copy
        let tmp = format!("{BIN}.new");
        fs::copy(&me, &tmp).context("copying binary")?;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755))?;
        fs::rename(&tmp, BIN)?;
    }
    let _ = Command::new("/usr/sbin/chown").args(["root:wheel", BIN]).status();

    // 2. write the plist (root:wheel, 0644 is what launchctl expect)
    fs::create_dir_all("/Library/Logs/jizo")?;
    fs::write(PLIST, plist())?;
    fs::set_permissions(PLIST, fs::Permissions::from_mode(0o644))?;
    let _ = Command::new("/usr/sbin/chown").args(["root:wheel", BIN]).status();

    // 3. (re)load the job so a new binary takes effect immediately
    stop();

    ensure!(
        launchctl(&["bootstrap", "system", PLIST]),
        "launchctl bootstrap failed"
    );
    Ok(())
}

/// Stop and remove the service. Policy and logs are intentionally kept
pub fn uninstall() -> Result<()> {
    stop();

    let _ = fs::remove_file(PLIST);
    let _ = fs::remove_file(BIN);
    Ok(())
}
