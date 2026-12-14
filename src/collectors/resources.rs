use super::{Collector, Context};
use crate::{
    event::{Actor, Observation},
    procfs::keyed_numbers,
};
use anyhow::{Context as _, Result};
use serde_json::json;
use std::{
    collections::BTreeMap,
    ffi::CString,
    fs,
    time::{Duration, Instant},
};

type ProcessCounters = (u64, u64, Option<u64>, Option<u64>);

pub struct Resources {
    interval: Duration,
    last: Option<Instant>,
    previous_cpu: Option<(u64, u64)>,
    processes: BTreeMap<u32, ProcessCounters>,
    disks: BTreeMap<String, (u64, u64)>,
    max_mounts: usize,
}

impl Resources {
    pub fn new(interval: Duration, max_mounts: usize) -> Self {
        Self {
            interval,
            last: None,
            previous_cpu: None,
            processes: BTreeMap::new(),
            disks: BTreeMap::new(),
            max_mounts,
        }
    }
}

pub fn cpu_totals(text: &str) -> Option<(u64, u64)> {
    let fields: Vec<u64> = text
        .lines()
        .next()?
        .split_whitespace()
        .skip(1)
        .take(8)
        .map(str::parse)
        .collect::<Result<_, _>>()
        .ok()?;
    if fields.len() < 4 {
        return None;
    }
    // guest time is already counted in user/nice; exclude fields 9 and 10.
    Some((
        fields.iter().sum(),
        fields[3] + fields.get(4).copied().unwrap_or(0),
    ))
}

fn mount_path(value: &str) -> String {
    value
        .replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

fn disk_usage(path: &str) -> Option<(u64, u64)> {
    let path = CString::new(path).ok()?;
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: path is NUL-terminated, stat points to writable, correctly sized memory.
    if unsafe { libc::statvfs(path.as_ptr(), stat.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: successful statvfs initialized the structure.
    let stat = unsafe { stat.assume_init() };
    Some((
        stat.f_blocks.saturating_mul(stat.f_frsize),
        stat.f_bavail.saturating_mul(stat.f_frsize),
    ))
}

impl Collector for Resources {
    fn name(&self) -> &'static str {
        "resources"
    }
    fn collect(&mut self, context: &Context<'_>) -> Result<Vec<Observation>> {
        if self
            .last
            .is_some_and(|last| context.now.duration_since(last) < self.interval)
        {
            return Ok(vec![]);
        }
        let elapsed = self
            .last
            .map(|last| context.now.duration_since(last).as_secs_f64())
            .unwrap_or(0.0);
        let mut events = Vec::new();
        let mut system = Observation::new(
            "resources",
            "system_sample",
            Actor::default(),
            "system".into(),
            json!({"sample_seconds": elapsed, "process_snapshot_capped": context.snapshot.capped}),
        );
        let cpu = cpu_totals(&fs::read_to_string("/proc/stat")?).context("malformed /proc/stat")?;
        if let Some((total, idle)) = self.previous_cpu {
            let delta = cpu.0.saturating_sub(total);
            if delta > 0 {
                system.metrics.insert(
                    "cpu_pct".into(),
                    100.0
                        * (1.0 - cpu.1.saturating_sub(idle) as f64 / delta as f64).clamp(0.0, 1.0),
                );
            }
        }
        self.previous_cpu = Some(cpu);
        let memory = keyed_numbers(&fs::read_to_string("/proc/meminfo")?);
        if let (Some(total), Some(available)) = (memory.get("MemTotal"), memory.get("MemAvailable"))
        {
            system.metrics.insert(
                "memory_used_bytes".into(),
                total.saturating_sub(*available) as f64 * 1024.0,
            );
            system
                .metrics
                .insert("memory_total_bytes".into(), *total as f64 * 1024.0);
        }
        if let Ok(text) = fs::read_to_string("/proc/sys/fs/file-nr") {
            let fields: Vec<u64> = text
                .split_whitespace()
                .filter_map(|s| s.parse().ok())
                .collect();
            if fields.len() >= 2 {
                system.metrics.insert(
                    "file_handles".into(),
                    fields[0].saturating_sub(fields[1]) as f64,
                );
            }
        }
        // diskstats provides per-device I/O counters, in 512-byte sectors.
        let mut disks = BTreeMap::new();
        if let Ok(text) = fs::read_to_string("/proc/diskstats") {
            for line in text.lines().take(self.max_mounts) {
                let f: Vec<_> = line.split_whitespace().collect();
                if f.len() < 10 {
                    continue;
                }
                let (Ok(read), Ok(write)) = (f[5].parse::<u64>(), f[9].parse::<u64>()) else {
                    continue;
                };
                if let Some((last_read, last_write)) = self.disks.get(f[2])
                    && elapsed > 0.0
                {
                    let mut event = Observation::new(
                        "resources",
                        "disk_io_sample",
                        Actor::default(),
                        format!("device:{}", f[2]),
                        json!({"sample_seconds": elapsed}),
                    );
                    event.metrics.insert(
                        "read_bytes_per_second".into(),
                        read.saturating_sub(*last_read) as f64 * 512.0 / elapsed,
                    );
                    event.metrics.insert(
                        "write_bytes_per_second".into(),
                        write.saturating_sub(*last_write) as f64 * 512.0 / elapsed,
                    );
                    events.push(event);
                }
                disks.insert(f[2].to_owned(), (read, write));
            }
        }
        self.disks = disks;
        events.push(system);
        if let Ok(mounts) = fs::read_to_string("/proc/self/mountinfo") {
            let mut seen = std::collections::HashSet::new();
            let mut sampled = 0;
            for line in mounts.lines() {
                let Some((left, right)) = line.split_once(" - ") else {
                    continue;
                };
                // Only local filesystems: statvfs on NFS/FUSE can block and cause egress.
                let kind = right.split_whitespace().next().unwrap_or("");
                if !matches!(
                    kind,
                    "ext2"
                        | "ext3"
                        | "ext4"
                        | "xfs"
                        | "btrfs"
                        | "tmpfs"
                        | "overlay"
                        | "vfat"
                        | "f2fs"
                        | "zfs"
                ) {
                    continue;
                }
                let f: Vec<_> = left.split_whitespace().collect();
                if f.len() < 5 || !seen.insert(f[2]) {
                    continue;
                }
                if sampled >= self.max_mounts {
                    break;
                }
                sampled += 1;
                let path = mount_path(f[4]);
                if let Some((total, free)) = disk_usage(&path) {
                    let mut event = Observation::new(
                        "resources",
                        "disk_space_sample",
                        Actor::default(),
                        path,
                        json!({"filesystem": kind}),
                    );
                    event
                        .metrics
                        .insert("disk_total_bytes".into(), total as f64);
                    event
                        .metrics
                        .insert("disk_available_bytes".into(), free as f64);
                    event.metrics.insert(
                        "disk_used_pct".into(),
                        if total == 0 {
                            0.0
                        } else {
                            100.0 * (1.0 - free as f64 / total as f64)
                        },
                    );
                    events.push(event);
                }
            }
        }
        // SAFETY: sysconf takes no pointers.
        let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as f64;
        let mut next = BTreeMap::new();
        for process in context.snapshot.processes.values() {
            let mut event = Observation::new(
                "resources",
                "process_sample",
                process.actor(),
                process
                    .exe
                    .clone()
                    .unwrap_or_else(|| format!("[{}]", process.comm)),
                json!({"fd_count_is_lower_bound": process.fds_capped, "sample_seconds": elapsed}),
            );
            for (name, value) in [
                ("rss_bytes", process.rss_bytes),
                ("virtual_bytes", process.virtual_bytes),
                ("fd_count", process.fd_count),
            ] {
                if let Some(value) = value {
                    event.metrics.insert(name.into(), value as f64);
                }
            }
            if let Some((start, ticks, read, write)) = self.processes.get(&process.pid)
                && *start == process.start
                && elapsed > 0.0
            {
                event.metrics.insert(
                    "cpu_pct".into(),
                    process.ticks.saturating_sub(*ticks) as f64 / hz / elapsed * 100.0,
                );
                if let (Some(value), Some(last)) = (process.read_bytes, read) {
                    event.metrics.insert(
                        "read_bytes_per_second".into(),
                        value.saturating_sub(*last) as f64 / elapsed,
                    );
                }
                if let (Some(value), Some(last)) = (process.write_bytes, write) {
                    event.metrics.insert(
                        "write_bytes_per_second".into(),
                        value.saturating_sub(*last) as f64 / elapsed,
                    );
                }
            }
            next.insert(
                process.pid,
                (
                    process.start,
                    process.ticks,
                    process.read_bytes,
                    process.write_bytes,
                ),
            );
            events.push(event);
        }
        self.processes = next;
        self.last = Some(context.now);
        Ok(events)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cpu_does_not_double_count_guest_time() {
        assert_eq!(
            cpu_totals("cpu 10 20 30 40 5 6 7 8 100 200\n"),
            Some((126, 45))
        );
        assert_eq!(cpu_totals("cpu"), None);
        assert_eq!(mount_path("/path\\040with\\134slash"), "/path with\\slash");
    }
}
