//! Process enumeration, user lookup and kill.
use sysinfo::{Pid, ProcessRefreshKind, System, Users};

/// What the daemon needs to know about one process
#[derive(Debug, Clone)]
pub struct ProcInfo {
    pub pid: i32,
    pub ruid: u32, // real user id
    pub euid: u32,
    /// Start time (seconds)
    pub start: u64,
    pub path: String,
}

/// Resolve a short user name to its id
pub fn uid_for_user(name: &str) -> Option<u32> {
    let Ok(users) = Users::new_with_refreshed_list() else {
        return None;
    };
    users.iter().find(|u| u.name() == name).map(|u| **u.id())
}

/// Send SIGKILL. Returns true if the signal was delivered
pub fn kill(pid: i32) -> bool {
    if pid <= 0 {
        return false;
    }
    let Ok(mut sys) = System::new() else {
        return false;
    };
    let target_pid = Pid::from_u32(pid.cast_unsigned());

    // refresh just the target process to verify it exists
    sys.refresh_processes_specifics(
        sysinfo::ProcessesToUpdate::Some(&[target_pid]),
        true,
        ProcessRefreshKind::nothing(),
    );

    if let Some(process) = sys.process(target_pid) {
        // Sends Signal::Kill (SIGKILL)
        return process.kill();
    }

    false
}

#[cfg(target_os = "macos")]
pub fn list() -> Vec<ProcInfo> {
    let Ok(mut sys) = System::new() else {
        return vec![];
    };

    // refresh only the exact fields needed
    let refresh_kind = ProcessRefreshKind::nothing()
        .with_user(sysinfo::UpdateKind::Always)
        .with_exe(sysinfo::UpdateKind::Always);
    sys.refresh_processes_specifics(sysinfo::ProcessesToUpdate::All, true, refresh_kind);

    sys.processes()
        .iter()
        .map(|(pid, proc)| {
            // On macOs sysinfo maps user_id() to the the process real UID.
            let ruid = proc.user_id().map(|uid| **uid).unwrap_or(0);
            let euid = proc.effective_user_id().map(|uid| **uid).unwrap_or(0);
            let path = proc
                .exe()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default();
            ProcInfo {
                pid: pid.as_u32().cast_signed(),
                ruid,
                euid,
                start: proc.start_time(),
                path,
            }
        })
        .collect()
}

#[allow(dead_code)]
pub fn list_by_user(name: &str) -> Vec<ProcInfo> {
    match uid_for_user(name) {
        Some(ruid) => list().into_iter().filter(|p| p.ruid == ruid).collect(),
        None => vec![],
    }
}
