use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    time::{SystemTime, UNIX_EPOCH},
};

pub fn timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Actor {
    pub pid: Option<u32>,
    pub exe: Option<String>,
    pub user: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Observation {
    pub timestamp: u64,
    pub class: String,
    pub action: String,
    pub actor: Actor,
    pub target: String,
    pub details: Value,
    pub metrics: BTreeMap<String, f64>,
}

impl Observation {
    pub fn new(class: &str, action: &str, actor: Actor, target: String, details: Value) -> Self {
        Self {
            timestamp: timestamp(),
            class: class.into(),
            action: action.into(),
            actor,
            target,
            details,
            metrics: BTreeMap::new(),
        }
    }

    pub fn key(&self) -> String {
        // JSON arrays avoid delimiter collisions in paths and user names.
        serde_json::to_string(&(
            &self.class,
            &self.action,
            &self.actor.exe,
            &self.target,
            &self.actor.user,
        ))
        .unwrap()
    }
}

#[derive(Serialize)]
pub struct Event<'a> {
    #[serde(flatten)]
    pub observation: &'a Observation,
    // Novelty relative to a local baseline, NEVER a probability of attack.
    pub deviation_score: f64,
    pub reason: String,
}
