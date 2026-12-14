use crate::event::{Observation, timestamp};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::{BufReader, BufWriter, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

#[derive(Default, Debug, Serialize, Deserialize)]
pub struct Distribution {
    pub samples: u64,
    pub mean: f64,
    pub m2: f64,
    pub min: f64,
    pub max: f64,
}

impl Distribution {
    fn observe(&mut self, value: f64) {
        self.samples += 1;
        let delta = value - self.mean;
        self.mean += delta / self.samples as f64;
        self.m2 += delta * (value - self.mean);
        if self.samples == 1 {
            self.min = value;
            self.max = value;
        } else {
            self.min = self.min.min(value);
            self.max = self.max.max(value);
        }
    }
    fn deviation(&self, value: f64) -> f64 {
        if self.samples < 2 {
            return 0.0;
        }
        let stddev = (self.m2.max(0.0) / (self.samples - 1) as f64).sqrt();
        // A relative floor keeps tiny changes in nearly constant measurements quiet.
        let scale = stddev.max(self.mean.abs() * 0.1).max(1.0);
        let z = (value - self.mean).abs() / scale;
        if z <= 3.0 { 0.0 } else { (z / 10.0).min(0.95) }
    }
}

#[derive(Default, Serialize, Deserialize)]
pub struct Profile {
    pub count: u64,
    pub frequency: f64,
    pub events_per_second: f64,
    pub peak_per_second: u64,
    pub metrics: BTreeMap<String, Distribution>,
    #[serde(skip)]
    bucket: Option<(u64, u64)>,
}

#[derive(Serialize, Deserialize)]
pub struct Baseline {
    pub version: u32,
    pub score_semantics: String,
    pub created_at: u64,
    pub duration_seconds: f64,
    pub total_events: u64,
    pub classes: BTreeMap<String, u64>,
    pub profiles: BTreeMap<String, Profile>,
}

impl Default for Baseline {
    fn default() -> Self {
        Self {
            version: 1,
            score_semantics: "novelty relative to observed baseline, not attack probability".into(),
            created_at: timestamp(),
            duration_seconds: 0.0,
            total_events: 0,
            classes: BTreeMap::new(),
            profiles: BTreeMap::new(),
        }
    }
}

impl Baseline {
    pub fn observe(&mut self, event: &Observation, second: u64, max_profiles: usize) -> Result<()> {
        let key = event.key();
        anyhow::ensure!(
            self.profiles.contains_key(&key) || self.profiles.len() < max_profiles,
            "baseline profile cap reached; narrow scopes or raise --max-profiles"
        );
        let profile = self.profiles.entry(key).or_default();
        profile.count += 1;
        let bucket = profile.bucket.get_or_insert((second, 0));
        if bucket.0 != second {
            *bucket = (second, 0);
        }
        bucket.1 += 1;
        profile.peak_per_second = profile.peak_per_second.max(bucket.1);
        for (metric, value) in &event.metrics {
            profile
                .metrics
                .entry(metric.clone())
                .or_default()
                .observe(*value);
        }
        *self.classes.entry(event.class.clone()).or_default() += 1;
        self.total_events += 1;
        Ok(())
    }

    pub fn finish(&mut self, seconds: f64) {
        self.duration_seconds = seconds;
        for profile in self.profiles.values_mut() {
            profile.frequency = profile.count as f64 / self.total_events.max(1) as f64;
            profile.events_per_second = profile.count as f64 / seconds.max(0.001);
        }
    }

    pub fn load(path: &Path) -> Result<Self> {
        let file = fs::File::open(path).with_context(|| {
            format!(
                "cannot open baseline {}; run `listener baseline learn` first",
                path.display()
            )
        })?;
        anyhow::ensure!(
            file.metadata()?.len() <= 128 * 1024 * 1024,
            "baseline exceeds 128 MiB limit"
        );
        let baseline: Self =
            serde_json::from_reader(BufReader::new(file)).context("invalid baseline JSON")?;
        anyhow::ensure!(
            baseline.version == 1
                && baseline.duration_seconds > 0.0
                && !baseline.profiles.is_empty(),
            "unsupported or empty baseline"
        );
        Ok(baseline)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let name = path
            .file_name()
            .context("baseline path must name a file")?
            .to_string_lossy();
        let tmp = path.with_file_name(format!(".{name}.{}.tmp", std::process::id()));
        let result = (|| -> Result<()> {
            let file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)?;
            let mut writer = BufWriter::new(file);
            serde_json::to_writer_pretty(&mut writer, self)?;
            writer.write_all(b"\n")?;
            writer.flush()?;
            writer.get_ref().sync_all()?;
            fs::rename(&tmp, path)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(tmp);
        }
        result.with_context(|| format!("cannot write baseline {}", path.display()))
    }
}

#[derive(Default)]
pub struct Scorer {
    buckets: BTreeMap<String, u64>,
    second: u64,
}

impl Scorer {
    pub fn score(
        &mut self,
        baseline: &Baseline,
        event: &Observation,
        second: u64,
    ) -> (f64, String) {
        if second != self.second {
            self.buckets.clear();
            self.second = second;
        }
        let key = event.key();
        let Some(profile) = baseline.profiles.get(&key) else {
            let reason = match event.class.as_str() {
                "process" => format!("new process executable/user combination: {}", event.target),
                "network" => format!(
                    "new {} endpoint {} for executable/user",
                    event.action, event.target
                ),
                "filesystem" => format!("new {} path {}", event.action, event.target),
                "auth" => format!("new auth {} for user/target {}", event.action, event.target),
                _ => format!("new resource subject {}", event.target),
            };
            return (0.95, reason);
        };
        let count = self.buckets.entry(key).or_default();
        *count += 1;
        let mut score = (0.2 * (1.0 - profile.frequency)).clamp(0.0, 0.2);
        let mut reason = "seen in baseline; normal observed frequency and measurements".to_owned();
        let ratio = *count as f64 / profile.peak_per_second.max(1) as f64;
        if ratio > 2.0 {
            score = (0.5 + (ratio - 2.0) * 0.1).min(0.95);
            reason = format!(
                "event velocity {count}/s exceeds baseline peak {}/s",
                profile.peak_per_second
            );
        }
        for (metric, value) in &event.metrics {
            if let Some(distribution) = profile.metrics.get(metric) {
                let deviation = distribution.deviation(*value);
                if deviation > score {
                    score = deviation;
                    reason = format!(
                        "{metric}={value:.2} outside baseline distribution (mean {:.2})",
                        distribution.mean
                    );
                }
            }
        }
        (score, reason)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::Actor;
    use serde_json::json;

    #[test]
    fn novelty_velocity_distribution_and_relearning() {
        let normal = Observation::new(
            "process",
            "exec_observed",
            Actor::default(),
            "/known".into(),
            json!({}),
        );
        let mut novel = normal.clone();
        novel.target = "/new".into();
        let mut baseline = Baseline::default();
        baseline.observe(&normal, 0, 100).unwrap();
        baseline.finish(10.0);
        let mut scorer = Scorer::default();
        assert!(scorer.score(&baseline, &normal, 0).0 <= 0.2);
        assert_eq!(scorer.score(&baseline, &novel, 0).0, 0.95);
        scorer.score(&baseline, &normal, 0);
        assert!(scorer.score(&baseline, &normal, 0).0 >= 0.5);
        baseline.observe(&novel, 1, 100).unwrap();
        baseline.finish(10.0);
        assert!(scorer.score(&baseline, &novel, 1).0 <= 0.2);
        let mut distribution = Distribution::default();
        for n in [99.0, 100.0, 101.0] {
            distribution.observe(n);
        }
        assert_eq!(distribution.deviation(100.0), 0.0);
        assert!(distribution.deviation(500.0) > 0.9);
    }
}
