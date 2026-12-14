use super::{Collector, Context};
use crate::event::{Actor, Observation};
use anyhow::Result;
use inotify::{EventMask, Inotify, WatchDescriptor, WatchMask};
use serde_json::json;
use std::{
    collections::HashMap,
    fs, io,
    path::PathBuf,
    time::{Duration, Instant},
};

struct PendingMove {
    path: PathBuf,
    watches: HashMap<WatchDescriptor, PathBuf>,
    since: Instant,
}

pub struct Filesystem {
    inotify: Inotify,
    paths: HashMap<WatchDescriptor, PathBuf>,
    pending_moves: HashMap<u32, PendingMove>,
    max_watches: usize,
    warned: bool,
}

impl Filesystem {
    pub fn new(roots: &[PathBuf], max_watches: usize) -> Result<Self> {
        let mut collector = Self {
            inotify: Inotify::init()?,
            paths: HashMap::new(),
            pending_moves: HashMap::new(),
            max_watches,
            warned: false,
        };
        for root in roots {
            collector.add_tree(root.clone());
        }
        anyhow::ensure!(
            !collector.paths.is_empty(),
            "none of the requested filesystem paths could be watched"
        );
        Ok(collector)
    }

    fn watch_count(&self) -> usize {
        self.paths.len()
            + self
                .pending_moves
                .values()
                .map(|pending| pending.watches.len())
                .sum::<usize>()
    }

    fn add_tree(&mut self, root: PathBuf) {
        // Bounded depth-first traversal; never follow directory symlinks.
        let mut stack = vec![root];
        while let Some(path) = stack.pop() {
            if self.watch_count() >= self.max_watches {
                if !self.warned {
                    eprintln!("filesystem: watch cap reached; some paths are unobserved");
                    self.warned = true;
                }
                break;
            }
            let Ok(metadata) = fs::symlink_metadata(&path) else {
                continue;
            };
            if metadata.file_type().is_symlink() || self.paths.values().any(|p| *p == path) {
                continue;
            }
            let mask = WatchMask::CREATE
                | WatchMask::MODIFY
                | WatchMask::DELETE
                | WatchMask::MOVED_FROM
                | WatchMask::MOVED_TO
                | WatchMask::ATTRIB
                | WatchMask::DELETE_SELF
                | WatchMask::MOVE_SELF
                | WatchMask::DONT_FOLLOW;
            match self.inotify.watches().add(&path, mask) {
                Ok(wd) => {
                    // A directory can return from outside with a different
                    // cookie while its original move is still pending.
                    for pending in self.pending_moves.values_mut() {
                        pending.watches.remove(&wd);
                    }
                    self.paths.insert(wd, path.clone());
                }
                Err(error) => {
                    eprintln!("filesystem: cannot watch {}: {error}", path.display());
                    continue;
                }
            }
            if metadata.is_dir()
                && let Ok(entries) = fs::read_dir(&path)
            {
                let budget = self
                    .max_watches
                    .saturating_sub(self.watch_count() + stack.len());
                let mut children = entries
                    .flatten()
                    .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()));
                stack.extend(children.by_ref().take(budget).map(|e| e.path()));
                if children.next().is_some() && !self.warned {
                    eprintln!("filesystem: recursive traversal capped");
                    self.warned = true;
                }
            }
        }
    }

    fn expire_moves(&mut self, now: Instant) {
        // A rename pair can straddle reads or polls. Allow a short grace period
        // before treating an unmatched source as a move outside our roots.
        self.pending_moves.retain(|_, pending| {
            if now.duration_since(pending.since) < Duration::from_millis(100) {
                return true;
            }
            for wd in pending.watches.keys() {
                let _ = self.inotify.watches().remove(wd.clone());
            }
            false
        });
    }
}

impl Collector for Filesystem {
    fn name(&self) -> &'static str {
        "filesystem"
    }
    fn collect(&mut self, context: &Context<'_>) -> Result<Vec<Observation>> {
        let mut observations = Vec::new();
        let mut buffer = [0u8; 65536];
        let mut consumed = 0;
        while consumed < context.max_events {
            let events = match self.inotify.read_events(&mut buffer) {
                Ok(events) => events
                    .map(|event| {
                        (
                            event.wd,
                            event.mask,
                            event.cookie,
                            event.name.map(|n| n.to_owned()),
                        )
                    })
                    .collect::<Vec<_>>(),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    self.expire_moves(context.now);
                    break;
                }
                Err(error) => return Err(error.into()),
            };
            if events.is_empty() {
                break;
            }
            consumed += events.len();
            for (wd, mask, cookie, name) in events {
                if mask.contains(EventMask::Q_OVERFLOW) {
                    eprintln!("filesystem: inotify queue overflow; events lost");
                    continue;
                }
                if mask.contains(EventMask::IGNORED) {
                    self.paths.remove(&wd);
                    for pending in self.pending_moves.values_mut() {
                        pending.watches.remove(&wd);
                    }
                    continue;
                }
                // Until a destination arrives, this subtree may be outside the
                // watched roots, so its descriptors are absent from paths.
                let Some(root) = self.paths.get(&wd).cloned() else {
                    continue;
                };
                let path = name.map(|n| root.join(n)).unwrap_or(root);
                if mask.contains(EventMask::ISDIR) && mask.contains(EventMask::MOVED_FROM) {
                    let mut watches = HashMap::new();
                    self.paths.retain(|wd, watched| {
                        if watched.starts_with(&path) {
                            watches.insert(wd.clone(), watched.clone());
                            false
                        } else {
                            true
                        }
                    });
                    self.pending_moves.insert(
                        cookie,
                        PendingMove {
                            path: path.clone(),
                            watches,
                            since: context.now,
                        },
                    );
                }
                if mask.contains(EventMask::ISDIR) && mask.contains(EventMask::MOVED_TO) {
                    if let Some(pending) = self.pending_moves.remove(&cookie) {
                        // Watches follow inodes across renames. Keep them so
                        // already queued events survive; only their paths change.
                        for (wd, watched) in pending.watches {
                            if let Ok(suffix) = watched.strip_prefix(&pending.path) {
                                self.paths.insert(wd, path.join(suffix));
                            }
                        }
                    }
                    if !self.paths.values().any(|watched| *watched == path) {
                        self.add_tree(path.clone());
                    }
                } else if mask.contains(EventMask::ISDIR) && mask.contains(EventMask::CREATE) {
                    self.add_tree(path.clone());
                }
                let action = if mask.contains(EventMask::MOVED_FROM) {
                    "rename_from"
                } else if mask.contains(EventMask::MOVED_TO) {
                    "rename_to"
                } else if mask.contains(EventMask::CREATE) {
                    "create"
                } else if mask.intersects(EventMask::DELETE | EventMask::DELETE_SELF) {
                    "delete"
                } else if mask.contains(EventMask::ATTRIB) {
                    "permissions_or_metadata"
                } else if mask.contains(EventMask::MOVE_SELF) {
                    "move_self"
                } else {
                    "modify"
                };
                // inotify provides no responsible PID/UID; do not invent attribution.
                observations.push(Observation::new(
                    "filesystem",
                    action,
                    Actor::default(),
                    path.to_string_lossy().into_owned(),
                    json!({"cookie": cookie, "is_dir": mask.contains(EventMask::ISDIR)}),
                ));
            }
        }
        Ok(observations)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::procfs::Snapshot;
    use std::{
        path::Path,
        sync::atomic::{AtomicUsize, Ordering},
        time::Instant,
    };

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let path = std::env::temp_dir().join(format!(
                "listener-filesystem-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn collect(collector: &mut Filesystem) -> Vec<Observation> {
        collector
            .collect(&Context {
                snapshot: &Snapshot::default(),
                now: Instant::now(),
                max_events: 10000,
            })
            .unwrap()
    }

    fn has_event(events: &[Observation], action: &str, path: &Path) -> bool {
        events
            .iter()
            .any(|event| event.action == action && event.target == path.to_string_lossy())
    }

    #[test]
    fn recursive_rename_preserves_queued_events_and_descendant_watches() {
        let fixture = Fixture::new();
        let old = fixture.0.join("old");
        let new = fixture.0.join("destination/new");
        fs::create_dir_all(old.join("child")).unwrap();
        fs::create_dir(new.parent().unwrap()).unwrap();
        fs::write(old.join("child/file"), "before").unwrap();
        let mut collector = Filesystem::new(std::slice::from_ref(&fixture.0), 4).unwrap();
        fs::rename(&old, &new).unwrap();
        fs::write(new.join("child/file"), "queued after rename").unwrap();
        let events = collect(&mut collector);
        assert!(
            has_event(&events, "modify", &new.join("child/file")),
            "{events:?}"
        );
        let from = events.iter().find(|e| e.action == "rename_from").unwrap();
        let to = events.iter().find(|e| e.action == "rename_to").unwrap();
        assert_eq!(from.target, old.to_string_lossy());
        assert_eq!(to.target, new.to_string_lossy());
        assert_ne!(from.details["cookie"], 0);
        assert_eq!(from.details["cookie"], to.details["cookie"]);
        fs::write(new.join("child/file"), "later").unwrap();
        assert!(has_event(
            &collect(&mut collector),
            "modify",
            &new.join("child/file")
        ));
        fs::rename(new.join("child/file"), new.join("child/renamed")).unwrap();
        let events = collect(&mut collector);
        assert!(has_event(&events, "rename_from", &new.join("child/file")));
        assert!(has_event(&events, "rename_to", &new.join("child/renamed")));
    }

    #[test]
    fn created_and_moved_in_directories_are_watched_recursively() {
        let fixture = Fixture::new();
        let watched = fixture.0.join("watched");
        fs::create_dir(&watched).unwrap();
        let mut collector = Filesystem::new(std::slice::from_ref(&watched), 16).unwrap();
        fs::create_dir_all(watched.join("created/child")).unwrap();
        collect(&mut collector);
        fs::write(watched.join("created/child/file"), "created").unwrap();
        assert!(has_event(
            &collect(&mut collector),
            "modify",
            &watched.join("created/child/file")
        ));

        let incoming = fixture.0.join("incoming");
        fs::create_dir_all(incoming.join("child")).unwrap();
        fs::rename(&incoming, watched.join("incoming")).unwrap();
        collect(&mut collector);
        fs::write(watched.join("incoming/child/file"), "moved in").unwrap();
        assert!(has_event(
            &collect(&mut collector),
            "modify",
            &watched.join("incoming/child/file")
        ));
    }

    #[test]
    fn moved_out_subtree_is_not_attributed_to_its_old_path() {
        let fixture = Fixture::new();
        let watched = fixture.0.join("watched");
        let old = watched.join("old");
        let outside = fixture.0.join("outside");
        fs::create_dir_all(old.join("child")).unwrap();
        let mut collector = Filesystem::new(std::slice::from_ref(&watched), 16).unwrap();
        fs::rename(&old, &outside).unwrap();
        fs::write(outside.join("child/file"), "outside").unwrap();
        let events = collect(&mut collector);
        assert!(has_event(&events, "rename_from", &old));
        assert!(!has_event(&events, "modify", &old.join("child/file")));
        collector
            .collect(&Context {
                snapshot: &Snapshot::default(),
                now: Instant::now() + Duration::from_secs(1),
                max_events: 10000,
            })
            .unwrap();
        assert_eq!(collector.paths.len(), 1);
        fs::write(outside.join("child/file"), "still outside").unwrap();
        assert!(collect(&mut collector).is_empty());
    }

    #[test]
    fn rename_pair_survives_read_and_poll_boundaries() {
        let fixture = Fixture::new();
        let old = fixture.0.join("old");
        let new = fixture.0.join("new");
        fs::create_dir_all(old.join("child")).unwrap();
        let mut collector = Filesystem::new(std::slice::from_ref(&fixture.0), 3).unwrap();
        // Each short-name event occupies 32 bytes. Put MOVED_FROM at the
        // end of the 64 KiB read buffer and MOVED_TO in the next read/poll.
        for i in 0..2047 {
            fs::File::create(fixture.0.join(format!("f{i}"))).unwrap();
        }
        fs::rename(&old, &new).unwrap();
        fs::write(new.join("child/file"), "after rename").unwrap();
        let events = collector
            .collect(&Context {
                snapshot: &Snapshot::default(),
                now: Instant::now(),
                max_events: 1,
            })
            .unwrap();
        assert!(has_event(&events, "rename_from", &old));
        assert!(!has_event(&events, "rename_to", &new));
        let events = collect(&mut collector);
        assert!(has_event(&events, "rename_to", &new));
        assert!(has_event(&events, "modify", &new.join("child/file")));
        assert_eq!(collector.watch_count(), 3);
    }

    #[test]
    fn recreating_old_directory_does_not_reuse_departed_watches() {
        let fixture = Fixture::new();
        let watched = fixture.0.join("watched");
        let old = watched.join("old");
        fs::create_dir_all(&old).unwrap();
        let mut collector = Filesystem::new(std::slice::from_ref(&watched), 16).unwrap();
        fs::rename(&old, fixture.0.join("outside")).unwrap();
        fs::create_dir(&old).unwrap();
        collect(&mut collector);
        collector
            .collect(&Context {
                snapshot: &Snapshot::default(),
                now: Instant::now() + Duration::from_secs(1),
                max_events: 10000,
            })
            .unwrap();
        fs::write(old.join("file"), "replacement").unwrap();
        assert!(has_event(
            &collect(&mut collector),
            "modify",
            &old.join("file")
        ));
    }
}
