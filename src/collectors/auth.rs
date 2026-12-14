use super::{Collector, Context};
use crate::event::{Actor, Observation};
use anyhow::Result;
use serde_json::json;
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    os::unix::fs::MetadataExt,
    path::PathBuf,
};

pub struct Auth {
    candidates: Vec<PathBuf>,
    current: Option<(PathBuf, u64, u64, File)>,
    pending: Vec<u8>,
    max_bytes: usize,
    warned: bool,
    initialized: bool,
    discarding_line: bool,
}

impl Auth {
    pub fn new(path: Option<PathBuf>, max_bytes: usize) -> Self {
        let mut auth = Self {
            candidates: path
                .map(|p| vec![p])
                .unwrap_or_else(|| vec!["/var/log/auth.log".into(), "/var/log/secure".into()]),
            current: None,
            pending: Vec::new(),
            max_bytes,
            warned: false,
            initialized: false,
            discarding_line: false,
        };
        // Establish the starting offset before the first potentially slow /proc scan.
        let _ = auth.open_current();
        auth
    }

    fn open_current(&mut self) -> Result<Option<(PathBuf, u64)>> {
        let selected = self.candidates.iter().find_map(|path| {
            // Opening, not just stat'ing, lets an unreadable auth.log fall back to secure.
            let file = File::open(path).ok()?;
            let metadata = file.metadata().ok()?;
            if !metadata.is_file() {
                return None;
            }
            Some((path.clone(), metadata, file))
        });
        let first = !self.initialized;
        self.initialized = true;
        let Some((path, metadata, mut file)) = selected else {
            if !self.warned {
                eprintln!("auth: no readable auth log; collector will retry");
                self.warned = true;
            }
            return Ok(None);
        };
        self.warned = false;
        let changed = self.current.as_ref().is_none_or(|(p, dev, ino, _)| {
            p != &path || *dev != metadata.dev() || *ino != metadata.ino()
        });
        if changed {
            if first {
                file.seek(SeekFrom::End(0))?;
            }
            self.pending.clear();
            self.discarding_line = false;
            self.current = Some((path.clone(), metadata.dev(), metadata.ino(), file));
        }
        Ok(Some((path, metadata.len())))
    }
}

fn word_after<'a>(line: &'a str, marker: &str) -> Option<&'a str> {
    line.split_once(marker)?.1.split_whitespace().next()
}

pub fn parse(line: &str, source: &str) -> Option<Observation> {
    let action = if line.contains("Failed password")
        || line.contains("authentication failure")
        || line.contains("FAILED LOGIN")
    {
        "failure"
    } else if line.contains("Accepted ") {
        "login"
    } else if line.contains("sudo:") || line.contains("sudo[") {
        "sudo"
    } else if line.contains("session opened") {
        "session_open"
    } else if line.contains("session closed") {
        "session_close"
    } else {
        return None;
    };
    let username = word_after(line, "for invalid user ")
        .or_else(|| word_after(line, "for user "))
        .or_else(|| word_after(line, " for "))
        .or_else(|| word_after(line, "user="))
        .or_else(|| {
            if action == "sudo" {
                line.split_once("sudo")
                    .and_then(|(_, s)| s.split_once(':'))
                    .and_then(|(_, s)| s.split_whitespace().next())
                    .filter(|s| !s.contains('('))
            } else {
                None
            }
        });
    let user = username.map(|s| {
        s.split('(')
            .next()
            .unwrap_or(s)
            .trim_matches(';')
            .to_owned()
    });
    let pid = line
        .split_once('[')
        .and_then(|(_, s)| s.split_once(']'))
        .and_then(|(p, _)| p.parse().ok());
    let address = word_after(line, " from ").filter(|s| s.parse::<std::net::IpAddr>().is_ok());
    let target = address
        .map(str::to_owned)
        .or_else(|| user.clone())
        .unwrap_or_else(|| source.into());
    // Never emit raw auth lines, sudo commands, passwords, or environment contents.
    Some(Observation::new(
        "auth",
        action,
        Actor {
            pid,
            exe: None,
            user,
        },
        target,
        json!({"source": source}),
    ))
}

impl Collector for Auth {
    fn name(&self) -> &'static str {
        "auth"
    }
    fn collect(&mut self, _: &Context<'_>) -> Result<Vec<Observation>> {
        let Some((path, length)) = self.open_current()? else {
            return Ok(vec![]);
        };
        let file = &mut self.current.as_mut().unwrap().3;
        if length < file.stream_position()? {
            file.seek(SeekFrom::Start(0))?;
            self.pending.clear();
            self.discarding_line = false;
        }
        let mut bytes = vec![0; self.max_bytes];
        let n = file.read(&mut bytes)?;
        self.pending.extend_from_slice(&bytes[..n]);
        let mut events = Vec::new();
        if let Some(end) = self.pending.iter().rposition(|b| *b == b'\n') {
            for line in self.pending[..end].split(|b| *b == b'\n') {
                if self.discarding_line {
                    self.discarding_line = false;
                    continue;
                }
                if line.len() <= 16384
                    && let Some(event) =
                        parse(&String::from_utf8_lossy(line), &path.to_string_lossy())
                {
                    events.push(event);
                }
            }
            self.pending.drain(..=end);
        }
        if self.pending.len() > 16384 {
            self.pending.clear();
            self.discarding_line = true;
            eprintln!("auth: oversized log line discarded");
        }
        Ok(events)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn auth_lines_are_structured_and_redacted() {
        let event = parse("Dec 14 host sshd[42]: Failed password for invalid user nobody from 192.0.2.1 port 50000 ssh2", "fixture").unwrap();
        assert_eq!(event.action, "failure");
        assert_eq!(event.actor.pid, Some(42));
        assert_eq!(event.actor.user.as_deref(), Some("nobody"));
        assert_eq!(event.target, "192.0.2.1");
        let event = parse(
            "Dec 14 host sudo: alice : TTY=pts/0 ; USER=root ; COMMAND=/bin/echo SECRET",
            "fixture",
        )
        .unwrap();
        assert_eq!(event.actor.user.as_deref(), Some("alice"));
        assert!(!serde_json::to_string(&event).unwrap().contains("SECRET"));
        assert!(parse("unrelated text", "fixture").is_none());
    }
}
