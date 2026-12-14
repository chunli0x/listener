#!/usr/bin/env python3
"""Live Linux smoke test. Only the test fixture opens loopback TCP connections.
Requires Python 3 and a C compiler; --require-strace also checks zero listener IP sockets.
All fixtures live in a temporary directory, removed after a successful or failed run.
"""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--binary", type=Path, default=ROOT / "target/x86_64-unknown-linux-musl/release/listener")
parser.add_argument("--require-strace", action="store_true")
args = parser.parse_args()
binary = args.binary.resolve()
assert binary.is_file(), f"build first: {binary}"
strace = shutil.which("strace")
assert strace or not args.require_strace, "strace is required for the egress assertion"

HELPER = r'''
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>
int main(int argc, char **argv) {
    if (argc != 2) return 2;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in peer = {.sin_family = AF_INET, .sin_port = htons(atoi(argv[1]))};
    inet_pton(AF_INET, "127.0.0.1", &peer.sin_addr);
    if (fd < 0 || connect(fd, (struct sockaddr *)&peer, sizeof(peer))) { perror("connect"); return 1; }
    puts("ready"); fflush(stdout);
    for (;;) pause();
}
'''


def wait_for(predicate, description, timeout=6):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        value = predicate()
        if value:
            return value
        time.sleep(0.05)
    raise AssertionError(f"timed out: {description}")


def read_events(path):
    if not path.exists():
        return []
    text = path.read_text()
    return [json.loads(line) for line in text.splitlines() if line and text.endswith("\n")]


with tempfile.TemporaryDirectory(prefix="listener-smoke-") as temporary:
    work = Path(temporary)
    watched = work / "watched"
    watched.mkdir()
    auth = work / "auth.log"
    auth.write_text("")
    baseline = work / "baseline.json"
    common = [str(binary), "--baseline", str(baseline), "--watch", str(watched),
              "--auth-log", str(auth), "--interval-ms", "100", "--resource-interval-ms", "300"]
    processes, handles, sockets, traces = [], [], [], []
    run_number = 0

    def launch(extra):
        global run_number
        run_number += 1
        command = common + extra
        if strace:
            trace = work / f"trace-{run_number}.log"
            traces.append(trace)
            command = [strace, "-f", "-qq", "-yy", "-e", "trace=network", "-o", str(trace)] + command
        stdout = open(work / f"stdout-{run_number}", "w+")
        stderr = open(work / f"stderr-{run_number}", "w+")
        handles.extend([stdout, stderr])
        process = subprocess.Popen(command, stdout=stdout, stderr=stderr)
        processes.append(process)
        return process, stdout, stderr

    def finish(run):
        process, stdout, stderr = run
        code = process.wait(timeout=15)
        stderr.seek(0)
        errors = stderr.read()
        assert code == 0, f"listener failed ({code}): {errors}"
        return errors

    def server():
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        sock.listen(8)
        sock.settimeout(3)
        sockets.append(sock)
        return sock

    def client(executable, listener):
        process = subprocess.Popen([str(executable), str(listener.getsockname()[1])], stdout=subprocess.PIPE, text=True)
        processes.append(process)
        assert process.stdout.readline().strip() == "ready", "fixture failed to connect"
        accepted, _ = listener.accept()
        sockets.append(accepted)
        return process

    def auth_event(user="normal-user", address="192.0.2.10"):
        with auth.open("a") as stream:
            stream.write(f"Dec 14 00:00:00 test sshd[123]: Accepted publickey for {user} from {address} port 4242 ssh2\n")

    try:
        source = work / "client.c"
        source.write_text(HELPER)
        known = work / "known-client"
        novel = work / "novel-client"
        subprocess.run(["cc", "-O2", str(source), "-o", str(known)], check=True)
        shutil.copy2(known, novel)
        normal_server = server()
        client(known, normal_server)
        learn = launch(["baseline", "learn", "--duration", "3"])
        wait_for(lambda: "collectors ready" in Path(learn[2].name).read_text(), "learning collectors ready")
        (watched / "normal").write_text("normal activity\n")
        auth_event()
        finish(learn)
        learned = json.loads(baseline.read_text())
        assert learned["version"] == 1 and learned["duration_seconds"] >= 2
        assert set(learned["classes"]) == {"process", "network", "filesystem", "auth", "resources"}, learned["classes"]
        assert learned["profiles"] and all("events_per_second" in p and "peak_per_second" in p for p in learned["profiles"].values())

        output = work / "events.ndjson"
        detection = launch(["--duration", "4", "--output", str(output)])
        initial = wait_for(lambda: read_events(output), "detection output")
        before_process = next(e for e in initial if e["class"] == "process" and e["actor"]["exe"] == str(known))
        before_network = next(e for e in initial if e["class"] == "network" and e["actor"]["exe"] == str(known) and e["action"] == "outbound_observed")
        novel_server = server()
        client(novel, novel_server)
        nested = watched / "nested"
        nested.mkdir()
        time.sleep(0.25)
        (nested / "new-file").write_text("test\n")
        auth_event("novel-user", "192.0.2.20")
        wait_for(lambda: any(e["class"] == "auth" and e["actor"]["user"] == "novel-user" for e in read_events(output)), "auth tail")
        rotated = watched / "renamed"
        nested.rename(rotated)
        auth.rename(work / "auth.log.1")
        auth.write_text("")
        auth_event("rotated-user")
        time.sleep(0.25)
        (rotated / "new-file").write_text("modified after rename\n")
        os.chmod(rotated / "new-file", 0o600)
        time.sleep(0.25)
        (rotated / "new-file").unlink()
        finish(detection)
        events = read_events(output)
        after_process = next(e for e in events if e["class"] == "process" and e["actor"]["exe"] == str(novel))
        after_network = next(e for e in events if e["class"] == "network" and e["actor"]["exe"] == str(novel) and e["action"] == "outbound_observed")
        for before, after in [(before_process, after_process), (before_network, after_network)]:
            assert before["deviation_score"] <= 0.2 and after["deviation_score"] >= 0.9
            assert after["deviation_score"] > before["deviation_score"]
        assert set(e["class"] for e in events) == {"process", "network", "filesystem", "auth", "resources"}
        assert any(e["class"] == "auth" and e["actor"]["user"] == "rotated-user" for e in events), "auth rotation"
        assert any(e["class"] == "filesystem" and e["action"] == "modify" and e["target"] == str(rotated / "new-file") for e in events), "renamed recursive watch"
        assert any(e["class"] == "filesystem" and e["action"] == "delete" for e in events)
        assert any("cpu_pct" in e["metrics"] and e["action"] == "process_sample" for e in events)
        assert any("disk_available_bytes" in e["metrics"] for e in events)

        # Put a marker in the old baseline, verify immediate deletion, then fresh learning.
        learned["profiles"]["obsolete-marker"] = next(iter(learned["profiles"].values()))
        baseline.write_text(json.dumps(learned))
        reset = launch(["baseline", "reset", "--duration", "1.5"])
        wait_for(lambda: not baseline.exists(), "baseline reset deletes old file immediately")
        finish(reset)
        assert "obsolete-marker" not in json.loads(baseline.read_text())["profiles"]
        relearned_output = work / "relearned.ndjson"
        finish(launch(["--duration", "0.6", "--output", str(relearned_output)]))
        relearned = read_events(relearned_output)
        reset_scores = {}
        for kind in ("process", "network"):
            match = next(e for e in relearned if e["class"] == kind and e["actor"]["exe"] == str(novel) and (kind == "process" or e["action"] == "outbound_observed"))
            assert match["deviation_score"] <= 0.2, match
            reset_scores[kind] = match["deviation_score"]

        # Verify the default stdout stream and a local Unix stream destination.
        stdout_run = launch(["--duration", "0.3"])
        finish(stdout_run)
        stdout_run[1].seek(0)
        assert all("deviation_score" in json.loads(line) for line in stdout_run[1].readlines())
        unix = socket.socket(socket.AF_UNIX)
        unix_path = work / "output.sock"
        unix.bind(str(unix_path))
        unix.listen(1)
        unix.settimeout(4)
        sockets.append(unix)
        unix_run = launch(["--duration", "0.4", "--output", f"unix:{unix_path}"])
        connection, _ = unix.accept()
        sockets.append(connection)
        connection.settimeout(4)
        chunks = []
        while True:
            chunk = connection.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
        finish(unix_run)
        assert [json.loads(line) for line in b"".join(chunks).splitlines()], "Unix output is empty"

        if strace:
            for trace in traces:
                text = trace.read_text()
                assert "AF_INET" not in text, f"listener created/used an IP socket: {text}"
                # Rust's UnixStream writes use sendto(MSG_NOSIGNAL). Allow
                # sends only on descriptors strace identifies as Unix streams.
                for line in text.splitlines():
                    if re.search(r"\b(?:sendto|sendmsg|sendmmsg)\(", line):
                        assert re.search(r"\b(?:sendto|sendmsg|sendmmsg)\(\d+<UNIX-STREAM:", line), line
        print("PASS: baseline learn, all five signal classes, process/TCP novelty, recursive rename, auth rotation, reset/relearn, stdout/file/Unix output")
        print("PASS: zero listener IP sockets/egress under strace" if strace else "SKIP: strace unavailable")
        print(f"process score: {before_process['deviation_score']:.6f} -> {after_process['deviation_score']:.6f}; after reset {reset_scores['process']:.6f}")
        print(f"network score: {before_network['deviation_score']:.6f} -> {after_network['deviation_score']:.6f}; after reset {reset_scores['network']:.6f}")
        print(json.dumps(after_process, separators=(",", ":")))
        print(json.dumps(after_network, separators=(",", ":")))
    finally:
        for process in reversed(processes):
            if process.poll() is None:
                process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        for handle in handles:
            handle.close()
        for sock in sockets:
            sock.close()
