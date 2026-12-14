# listener — a host activity listener and anomaly detector

A single static binary for Linux that watches a host's activity, learns what is normal, and
emits a stream of structured events with a per-event deviation (anomaly) score. Detection only:
it reports deviations; a separate consumer decides what to do.

## What it is (and is not)

- IS: a local, offline host telemetry + anomaly-detection agent.
- IS NOT: an enforcement layer (no kill-switch), a model, or anything that signs or moves funds.
  It holds no secrets and makes no outbound network calls.

## Signals (collectors)

1. Process exec — process/tree events (auditd or eBPF).
2. Network — socket listen/connect/accept events (netlink/conn), local and remote endpoints.
3. Filesystem — file create/modify/delete/rename/permission events (inotify/fanotify), scoped paths.
4. Auth — logins, sudo, auth failures (journald / auth.log).
5. Resources — cpu/mem/disk/fd per process and system-level.

## Baseline ("learn normal")

- Unsupervised: learn frequency/velocity/distribution over (process, socket, path, user) during a
  CLEAN window captured at a known-good moment (`listener baseline learn`).
- Emit a per-event deviation ("novelty") score, NOT a probability-of-attack. Novelty and attack
  risk are distinct, and the tool says so explicitly.
- `listener baseline reset` re-baselines after legitimate change (an upgrade, a new service)
  without tripping false positives.

## Output

Newline-delimited JSON events to stdout, a file, or a unix socket. Each event carries: timestamp,
event class, actor (pid / exe / user), target (path or endpoint), and a deviation score with a
reason (e.g. "new outbound endpoint 203.0.113.1:443 from exe /usr/bin/foo").

## Guardrails / non-goals

- No enforcement, no kill-switch, no model, no keys, no network egress. Fully local.
- Low overhead: must run idle without starving a 4 vCPU / 8 GB box; collectors must be cappable.
- Deterministic and auditable: the baseline is inspectable; no baked-in vendor or telemetry.

## Tech

- Rust, single musl-linked static binary. Modular collectors behind one trait. No runtime service
  dependency beyond the OS primitives it reads.

## Acceptance

1. `cargo build --release` produces a single static binary.
2. On a Linux host it runs as a daemon and emits the 5 signal classes as JSON.
3. `baseline learn` over a clean window, then a planted anomaly (an unknown exe spawning plus a
   novel outbound endpoint) is flagged with a raised deviation score.
4. `baseline reset` after a legitimate change stops the now-normal signal from flagging.
5. Zero outbound network calls (verified by test); no secrets in the repo.

## License

Apache-2.0.
