mod baseline;
mod collectors;
mod event;
mod procfs;

use anyhow::{Context as _, Result};
use baseline::{Baseline, Scorer};
use clap::{Parser, Subcommand};
use collectors::{Collector, Context};
use event::Event;
use std::{
    collections::{HashMap, HashSet},
    fs::{self, OpenOptions},
    io::{self, BufWriter, Write},
    os::unix::{fs::OpenOptionsExt, net::UnixStream},
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

static STOP: AtomicBool = AtomicBool::new(false);
extern "C" fn stop(_: libc::c_int) {
    STOP.store(true, Ordering::Relaxed);
}

#[derive(Parser)]
#[command(
    version,
    about = "Offline Linux host telemetry and novelty detection (not attack probability)"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
    /// Baseline JSON file.
    #[arg(long, global = true, default_value = "baseline.json")]
    baseline: PathBuf,
    /// Observation window in seconds (learn/reset default: 60; detection: unlimited).
    #[arg(long, global = true, value_parser = positive_seconds)]
    duration: Option<f64>,
    /// Polling cadence; faster polling still cannot capture every short-lived process/socket.
    #[arg(long, global = true, default_value_t = 1000, value_parser = clap::value_parser!(u64).range(50..=60000))]
    interval_ms: u64,
    /// Resource sampling cadence, in milliseconds.
    #[arg(long, global = true, default_value_t = 5000, value_parser = clap::value_parser!(u64).range(50..=3600000))]
    resource_interval_ms: u64,
    /// Scoped filesystem path; repeat for several roots. Default: /etc.
    #[arg(long, global = true)]
    watch: Vec<PathBuf>,
    /// Auth file override; default: /var/log/auth.log, falling back to /var/log/secure.
    #[arg(long, global = true)]
    auth_log: Option<PathBuf>,
    /// NDJSON destination: stdout (-), file path, or unix:/path/to/socket.
    #[arg(long, global = true, default_value = "-")]
    output: String,
    /// Explicitly disable collectors (comma-separated).
    #[arg(long, global = true, value_delimiter = ',', value_parser = ["process", "network", "filesystem", "auth", "resources"])]
    disable: Vec<String>,
    #[arg(long, global = true, default_value_t = 4096, value_parser = positive_limit)]
    max_processes: usize,
    #[arg(long, global = true, default_value_t = 1024, value_parser = positive_limit)]
    max_fds: usize,
    #[arg(long, global = true, default_value_t = 16384, value_parser = positive_limit)]
    max_sockets: usize,
    #[arg(long, global = true, default_value_t = 8192, value_parser = positive_limit)]
    max_watches: usize,
    #[arg(long, global = true, default_value_t = 4096, value_parser = positive_limit)]
    max_events: usize,
    #[arg(long, global = true, default_value_t = 65536, value_parser = positive_limit)]
    max_auth_bytes: usize,
    #[arg(long, global = true, default_value_t = 100000, value_parser = positive_limit)]
    max_profiles: usize,
    #[arg(long, global = true, default_value_t = 128, value_parser = positive_limit)]
    max_mounts: usize,
}

fn positive_seconds(text: &str) -> std::result::Result<f64, String> {
    let value: f64 = text.parse().map_err(|_| "expected seconds".to_owned())?;
    if value.is_finite() && value > 0.0 && value <= 31_536_000.0 {
        Ok(value)
    } else {
        Err("duration must be in (0, 31536000] seconds".into())
    }
}
fn positive_limit(text: &str) -> std::result::Result<usize, String> {
    let value: usize = text
        .parse()
        .map_err(|_| "expected a positive integer".to_owned())?;
    if (1..=1_000_000).contains(&value) {
        Ok(value)
    } else {
        Err("limit must be in 1..=1000000".into())
    }
}

#[derive(Subcommand)]
enum Command {
    /// Learn or replace an inspectable local baseline.
    Baseline {
        #[command(subcommand)]
        action: BaselineAction,
    },
}
#[derive(Subcommand)]
enum BaselineAction {
    /// Learn from a known-good observation window.
    Learn,
    /// Delete the previous baseline immediately, then learn a fresh one.
    Reset,
}

struct Engine {
    collectors: Vec<Box<dyn Collector>>,
    names: HashMap<u32, String>,
    warned: HashSet<String>,
}

impl Engine {
    fn new(cli: &Cli) -> Result<Self> {
        let mut collectors: Vec<Box<dyn Collector>> = Vec::new();
        let enabled = |name| !cli.disable.iter().any(|d| d == name);
        if enabled("process") {
            collectors.push(Box::new(collectors::process::Processes::default()));
        }
        if enabled("network") {
            collectors.push(Box::new(collectors::network::Network::new(cli.max_sockets)));
        }
        if enabled("filesystem") {
            let roots = if cli.watch.is_empty() {
                vec![PathBuf::from("/etc")]
            } else {
                cli.watch.clone()
            };
            let roots: Vec<_> = roots
                .into_iter()
                .map(fs::canonicalize)
                .collect::<io::Result<_>>()
                .context("invalid --watch path")?;
            collectors.push(Box::new(collectors::filesystem::Filesystem::new(
                &roots,
                cli.max_watches,
            )?));
        }
        if enabled("auth") {
            collectors.push(Box::new(collectors::auth::Auth::new(
                cli.auth_log.clone(),
                cli.max_auth_bytes,
            )));
        }
        if enabled("resources") {
            collectors.push(Box::new(collectors::resources::Resources::new(
                Duration::from_millis(cli.resource_interval_ms),
                cli.max_mounts,
            )));
        }
        anyhow::ensure!(
            !collectors.is_empty(),
            "at least one collector must be enabled"
        );
        Ok(Self {
            collectors,
            names: procfs::users(),
            warned: HashSet::new(),
        })
    }

    fn poll(&mut self, cli: &Cli) -> Vec<event::Observation> {
        let snapshot = procfs::snapshot(&self.names, cli.max_processes, cli.max_fds);
        if (snapshot.capped || snapshot.processes.values().any(|p| p.fds_capped))
            && self.warned.insert("proc-cap".into())
        {
            eprintln!(
                "/proc: process/fd cap reached; attribution and measurements may be incomplete"
            );
        }
        if snapshot.processes.is_empty() && self.warned.insert("proc-empty".into()) {
            eprintln!("/proc: no readable processes; check procfs permissions");
        }
        let context = Context {
            snapshot: &snapshot,
            now: Instant::now(),
            max_events: cli.max_events,
        };
        let mut events = Vec::new();
        for collector in &mut self.collectors {
            let name = collector.name();
            match collector.collect(&context) {
                Ok(mut observations) => {
                    self.warned.remove(name);
                    if observations.len() > cli.max_events
                        && self.warned.insert(format!("{name}-cap"))
                    {
                        eprintln!("{name}: per-poll event cap reached; events dropped");
                    }
                    observations.truncate(cli.max_events);
                    events.extend(observations);
                }
                Err(error) => {
                    if self.warned.insert(name.into()) {
                        eprintln!("{name}: {error:#}; collector will retry");
                    }
                }
            }
        }
        events
    }
}

fn output(destination: &str) -> Result<Box<dyn Write>> {
    if destination == "-" {
        return Ok(Box::new(BufWriter::new(io::stdout())));
    }
    if let Some(path) = destination.strip_prefix("unix:") {
        // AF_UNIX only. This binary never creates AF_INET/AF_INET6 sockets or resolves DNS.
        let socket = UnixStream::connect(path)
            .with_context(|| format!("cannot connect to local Unix socket {path}"))?;
        socket.set_write_timeout(Some(Duration::from_secs(2)))?;
        return Ok(Box::new(BufWriter::new(socket)));
    }
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(destination)
        .with_context(|| format!("cannot open output {destination}"))?;
    Ok(Box::new(BufWriter::new(file)))
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    // SAFETY: the handler only stores to a lock-free atomic flag.
    unsafe {
        libc::signal(libc::SIGINT, stop as *const () as libc::sighandler_t);
        libc::signal(libc::SIGTERM, stop as *const () as libc::sighandler_t);
    }
    let learning = cli.command.is_some();
    if matches!(
        cli.command,
        Some(Command::Baseline {
            action: BaselineAction::Reset
        })
    ) {
        match fs::remove_file(&cli.baseline) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("cannot clear baseline"),
        }
        eprintln!("cleared baseline {}", cli.baseline.display());
    }
    let mut baseline = if learning {
        Baseline::default()
    } else {
        Baseline::load(&cli.baseline)?
    };
    let mut writer = if learning {
        None
    } else {
        Some(output(&cli.output)?)
    };
    let mut engine = Engine::new(&cli)?;
    let mut scorer = Scorer::default();
    let started = Instant::now();
    let duration = cli
        .duration
        .or(if learning { Some(60.0) } else { None })
        .map(Duration::from_secs_f64);
    let interval = Duration::from_millis(cli.interval_ms);
    let mut ready = false;
    eprintln!(
        "{}; scores express novelty, not attack probability",
        if learning {
            "learning baseline"
        } else {
            "detecting"
        }
    );
    while !STOP.load(Ordering::Relaxed) && duration.is_none_or(|d| started.elapsed() < d) {
        let poll_started = Instant::now();
        let second = started.elapsed().as_secs();
        for observation in engine.poll(&cli) {
            if learning {
                baseline.observe(&observation, second, cli.max_profiles)?;
            } else {
                let (deviation_score, reason) = scorer.score(&baseline, &observation, second);
                let event = Event {
                    observation: &observation,
                    deviation_score,
                    reason,
                };
                let writer = writer.as_mut().unwrap();
                serde_json::to_writer(&mut *writer, &event)?;
                writer.write_all(b"\n")?;
            }
        }
        if let Some(writer) = writer.as_mut() {
            writer.flush()?;
        }
        if !ready {
            eprintln!("collectors ready");
            ready = true;
        }
        // Short sleeps allow SIGTERM/SIGINT to finish promptly, even at slow polling cadences.
        let sleep_until = poll_started + interval;
        while !STOP.load(Ordering::Relaxed)
            && Instant::now() < sleep_until
            && duration.is_none_or(|d| started.elapsed() < d)
        {
            let remaining = sleep_until.saturating_duration_since(Instant::now());
            let remaining = duration
                .map(|d| d.saturating_sub(started.elapsed()).min(remaining))
                .unwrap_or(remaining);
            std::thread::sleep(remaining.min(Duration::from_millis(100)));
        }
    }
    if learning {
        anyhow::ensure!(
            baseline.total_events > 0,
            "no events observed; refusing to save an empty baseline"
        );
        baseline.finish(started.elapsed().as_secs_f64());
        baseline.save(&cli.baseline)?;
        eprintln!(
            "saved {} events across {} profiles to {}",
            baseline.total_events,
            baseline.profiles.len(),
            cli.baseline.display()
        );
    }
    Ok(())
}
