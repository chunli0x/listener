# listener

A single static binary for Linux that watches a host's activity, learns what is normal, and
emits a stream of structured events with a per-event deviation (anomaly) score. Detection only:
it reports deviations; a separate consumer decides what to do.

## What it does

`listener` collects five signal classes from the OS:

- **process** — new process executions (exe / pid / user / parent)
- **network** — TCP/UDP sockets and remote endpoints
- **filesystem** — file create / modify / delete / rename (recursive inotify)
- **auth** — auth.log login and privilege events
- **resources** — cpu / memory / disk / fd usage

It builds an unsupervised baseline of "normal" activity for these signals, then scores each new
observation by how far it deviates from that baseline.

## Build

```sh
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh   # Rust toolchain
cargo build --release
```

Produces a musl-linked static binary at `target/x86_64-unknown-linux-musl/release/listener`.

## Usage

```sh
listener baseline learn           # observe for a window and record the baseline
listener                           # detection mode: emit events as newline-delimited JSON
listener baseline reset            # clear and relearn the baseline
```

Detection writes newline-delimited JSON to stdout (`--output file` or `unix://...` supported).
A sample event:

```json
{"timestamp":1797216349400,"class":"network","action":"outbound_observed",
 "actor":{"pid":842128,"exe":"/home/hermes/dev/novel-client","user":"hermes"},
 "target":"tcp://127.0.0.1:48723","metrics":{},
 "deviation_score":0.95,"reason":"new outbound_observed endpoint tcp://127.0.0.1:48723 for executable/user"}
```

The `deviation_score` is a novelty measure (how far from baseline), not a probability of attack.
The two are different, deliberately.

## Guardrails

- Detection only. No enforcement, no kill-switch, no model, no keys.
- Makes no outbound network calls of its own.
- Fully local and offline.

## Tests

```sh
cargo test
python3 tests/smoke.py                # live smoke test
python3 tests/smoke.py --require-strace   # also assert zero listener egress
```

## License

Apache-2.0.
