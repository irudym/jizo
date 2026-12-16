//! Append-only JSON-lines event log of blocked / would-block launches.
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::{
    fs::{self, OpenOptions},
    path::Path,
};

use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::config::Action;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    pub ts: u64, //unix seconds
    pub user: String,
    pub pid: i32,
    pub path: String,
    // default - keeps old log lines readable if we add fields later
    #[serde(default)]
    pub signing_id: Option<String>,
    #[serde(default)]
    pub team_id: Option<String>,
    #[serde(default)]
    pub veriefied: bool,
    /// "killed" or "would_kill" (audit mode)
    pub action: String,
    pub reason: String,
}

const MAX_BYTES: u64 = 5 * 1024 * 1024; // 5MB per log file

pub fn append(path: &Path, ev: &Event) -> Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    // simple rotation, rename the current file to events.jsonl1, the old file will be overwritten
    if fs::metadata(path).map(|m| m.len() > MAX_BYTES).unwrap_or(false) {
        let _ = fs::rename(path, path.with_extension("jsonl.1"));
    }
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)?;
    let mut line = serde_json::to_string(ev)?;
    line.push('\n');
    f.write_all(line.as_bytes())?;

    Ok(())
}

/// Read the rotated file first, then the current one: oldest to newest.
/// Lines that fail to parse are skipped instead of failing the whole read
pub fn read_all(path: &Path) -> Vec<Event> {
    let mut out = vec![];
    for p in [path.with_extension("jsonl.1"), path.to_path_buf()] {
        if let Ok(f) = fs::File::open(&p) {
            for line in BufReader::new(f).lines().map_while(Result::ok) {
                if let Ok(ev) = serde_json::from_str::<Event>(&line) {
                    out.push(ev);
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn append_then_read() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("events.jsonl");
        let ev = Event {
            ts: 1,
            user: "lea".into(),
            pid: 42,
            path: "/x".into(),
            signing_id: None,
            team_id: None,
            veriefied: false,
            action: "would_kill".into(),
            reason: "test".into(),
        };
        append(&p, &ev).unwrap();
        append(&p, &ev).unwrap();
        // A damage line must be skipped, not break the whole read
        OpenOptions::new()
            .append(true)
            .open(&p)
            .unwrap()
            .write_all(b"not json\n")
            .unwrap();
        assert_eq!(read_all(&p).len(), 2);
    }
}
