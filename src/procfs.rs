use crate::event::Actor;
use std::{
    collections::{BTreeMap, HashMap},
    fs,
    path::PathBuf,
};

#[derive(Clone, Debug)]
pub struct Process {
    pub pid: u32,
    pub ppid: u32,
    pub comm: String,
    pub exe: Option<String>,
    pub user: String,
    pub start: u64,
    pub ticks: u64,
    pub rss_bytes: Option<u64>,
    pub virtual_bytes: Option<u64>,
    pub fd_count: Option<u64>,
    pub fds_capped: bool,
    pub read_bytes: Option<u64>,
    pub write_bytes: Option<u64>,
}

impl Process {
    pub fn actor(&self) -> Actor {
        Actor {
            pid: Some(self.pid),
            exe: self.exe.clone(),
            user: Some(self.user.clone()),
        }
    }
}

#[derive(Default)]
pub struct Snapshot {
    pub processes: BTreeMap<u32, Process>,
    pub sockets: HashMap<u64, u32>,
    pub capped: bool,
}

pub fn users() -> HashMap<u32, String> {
    fs::read_to_string("/etc/passwd")
        .unwrap_or_default()
        .lines()
        .filter_map(|line| {
            let fields: Vec<_> = line.split(':').collect();
            Some((fields.get(2)?.parse().ok()?, fields.first()?.to_string()))
        })
        .collect()
}

pub fn stat_fields(text: &str) -> Option<(u32, u64, u64)> {
    // comm can contain spaces and parentheses; the final ')' closes field 2.
    let fields: Vec<_> = text
        .get(text.rfind(')')? + 1..)?
        .split_whitespace()
        .collect();
    Some((
        fields.get(1)?.parse().ok()?,
        fields.get(11)?.parse::<u64>().ok()? + fields.get(12)?.parse::<u64>().ok()?,
        fields.get(19)?.parse().ok()?,
    ))
}

pub fn keyed_numbers(text: &str) -> HashMap<String, u64> {
    text.lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            Some((
                fields.next()?.trim_end_matches(':').to_owned(),
                fields.next()?.parse().ok()?,
            ))
        })
        .collect()
}

pub fn snapshot(names: &HashMap<u32, String>, max_processes: usize, max_fds: usize) -> Snapshot {
    let mut snapshot = Snapshot::default();
    let Ok(entries) = fs::read_dir("/proc") else {
        return snapshot;
    };
    let mut pids: Vec<u32> = entries
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse().ok())
        .collect();
    pids.sort_unstable();
    snapshot.capped = pids.len() > max_processes;
    // SAFETY: sysconf has no pointer arguments or side effects.
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(1) as u64;
    for pid in pids.into_iter().take(max_processes) {
        let root = PathBuf::from(format!("/proc/{pid}"));
        let Ok(stat) = fs::read_to_string(root.join("stat")) else {
            continue;
        };
        let Some((ppid, ticks, start)) = stat_fields(&stat) else {
            continue;
        };
        let status = fs::read_to_string(root.join("status")).unwrap_or_default();
        let uid = status
            .lines()
            .find(|line| line.starts_with("Uid:"))
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u32>().ok());
        let user = uid
            .map(|u| names.get(&u).cloned().unwrap_or_else(|| u.to_string()))
            .unwrap_or_else(|| "unknown".into());
        let memory: Vec<u64> = fs::read_to_string(root.join("statm"))
            .unwrap_or_default()
            .split_whitespace()
            .filter_map(|s| s.parse().ok())
            .collect();
        let io = keyed_numbers(&fs::read_to_string(root.join("io")).unwrap_or_default());
        let mut fd_count = 0;
        let mut fds_capped = false;
        let mut fds_readable = false;
        if let Ok(fds) = fs::read_dir(root.join("fd")) {
            fds_readable = true;
            for fd in fds.flatten().take(max_fds + 1) {
                if fd_count as usize == max_fds {
                    fds_capped = true;
                    break;
                }
                fd_count += 1;
                if let Ok(link) = fs::read_link(fd.path())
                    && let Some(inode) = link
                        .to_str()
                        .and_then(|s| s.strip_prefix("socket:["))
                        .and_then(|s| s.strip_suffix(']'))
                        .and_then(|s| s.parse::<u64>().ok())
                {
                    snapshot.sockets.entry(inode).or_insert(pid);
                }
            }
        }
        let process = Process {
            pid,
            ppid,
            start,
            ticks,
            user,
            comm: fs::read_to_string(root.join("comm"))
                .unwrap_or_default()
                .trim_end()
                .to_owned(),
            exe: fs::read_link(root.join("exe"))
                .ok()
                .map(|p| p.to_string_lossy().into_owned()),
            rss_bytes: memory.get(1).map(|n| n * page_size),
            virtual_bytes: memory.first().map(|n| n * page_size),
            fd_count: fds_readable.then_some(fd_count),
            fds_capped,
            read_bytes: io.get("read_bytes").copied(),
            write_bytes: io.get("write_bytes").copied(),
        };
        // Avoid attributing a recycled PID's files to the previous process.
        if fs::read_to_string(root.join("stat"))
            .ok()
            .and_then(|s| stat_fields(&s))
            .is_some_and(|(_, _, last_start)| start == last_start)
        {
            snapshot.processes.insert(pid, process);
        }
    }
    snapshot
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stat_comm_with_spaces_and_parentheses() {
        let mut fields = vec!["0"; 22];
        fields[0] = "S";
        fields[1] = "123";
        fields[11] = "9";
        fields[12] = "4";
        fields[19] = "888";
        assert_eq!(
            stat_fields(&format!("42 (odd ) process) {}", fields.join(" "))),
            Some((123, 13, 888))
        );
        assert_eq!(stat_fields("broken"), None);
    }
}
