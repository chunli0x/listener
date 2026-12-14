use super::{Collector, Context};
use crate::event::Observation;
use anyhow::Result;
use serde_json::json;
use std::collections::BTreeMap;

#[derive(Default)]
pub struct Processes {
    previous: BTreeMap<u32, (u64, Option<String>)>,
}

impl Collector for Processes {
    fn name(&self) -> &'static str {
        "process"
    }
    fn collect(&mut self, context: &Context<'_>) -> Result<Vec<Observation>> {
        let mut events = Vec::new();
        let mut next = BTreeMap::new();
        for process in context.snapshot.processes.values() {
            let identity = (process.start, process.exe.clone());
            if self.previous.get(&process.pid) != Some(&identity) {
                events.push(Observation::new("process", "exec_observed", process.actor(), process.exe.clone().unwrap_or_else(|| format!("[{}]", process.comm)), json!({"ppid": process.ppid, "comm": process.comm, "start_ticks": process.start})));
            }
            next.insert(process.pid, identity);
        }
        self.previous = next;
        Ok(events)
    }
}
