pub mod auth;
pub mod filesystem;
pub mod network;
pub mod process;
pub mod resources;

use crate::{event::Observation, procfs::Snapshot};
use anyhow::Result;
use std::time::Instant;

pub struct Context<'a> {
    pub snapshot: &'a Snapshot,
    pub now: Instant,
    pub max_events: usize,
}

pub trait Collector {
    fn name(&self) -> &'static str;
    fn collect(&mut self, context: &Context<'_>) -> Result<Vec<Observation>>;
}
