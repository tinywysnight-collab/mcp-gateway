#!/usr/bin/env python3
"""Run a disposable direct HTTPS performance test with the four real demos."""

import argparse
import json
import os
import re
import signal
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SERVICES = ("mcp-notes", "mcp-projects", "rest-profile", "rest-reports")
SCENARIOS = (
    "rest_get_profile",
    "rest_list_reports",
    "rest_get_report",
    "mcp_ping",
    "mcp_list_notes",
    "mcp_call_get_note",
    "mcp_call_list_projects",
)
ENV = dict(os.environ, GOMAXPROCS="4", MCP_GATEWAY_LOCAL_AUTH="development")
ENV.pop("LOADTEST_TOKEN", None)
for key in list(ENV):
    if key.startswith("OTEL_EXPORTER_"):
        ENV.pop(key)


def now():
    return datetime.now(timezone.utc).isoformat()


def save(path, data):
    path.write_text(json.dumps(data, indent=2) + "\n")


class Lab:
    def __init__(self, tmp, out, memory_limit=None):
        self.tmp, self.out = tmp, out
        self.gateway_env = ENV.copy()
        if memory_limit:
            self.gateway_env["GOMEMLIMIT"] = memory_limit
        else:
            self.gateway_env.pop("GOMEMLIMIT", None)
        self.procs = {}
        self.stop = threading.Event()
        self.monitor = threading.Thread(target=self.sample, daemon=True)
        self.print_lock = threading.Lock()
        self.run_id = 0

    def setup(self):
        self.out.mkdir(parents=True, exist_ok=False)
        self.bin = self.tmp / "bin"
        self.bin.mkdir()
        subprocess.run(
            [
                "go",
                "build",
                "-trimpath",
                "-o",
                str(self.bin) + "/",
                "./cmd/gateway",
                "./cmd/demo-init",
                "./cmd/loadtest",
                "./demos/...",
            ],
            cwd=ROOT,
            check=True,
        )
        self.home = self.tmp / "config"
        subprocess.run(
            [self.bin / "demo-init", "-out", self.home], cwd=ROOT, check=True, stdout=subprocess.DEVNULL
        )
        self.client = self.home / "client"
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.load_verify_locations(cafile=str(self.client / "ca.crt"))
        self.tls = ctx
        ctx.load_cert_chain(self.client / "tls.crt", self.client / "tls.key")
        self.http = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx)
        )
        # Keep all addresses on loopback, even when other demos are running.
        allocated = []
        for _ in range(6):
            sock = socket.socket()
            sock.bind(("127.0.0.1", 0))
            allocated.append(sock)
        self.ports = dict(zip((*SERVICES, "gateway", "metrics"), (s.getsockname()[1] for s in allocated)))
        for name in (*SERVICES, "gateway"):
            file = self.home / name / (name + ".yaml")
            body = re.sub(
                r"^listen: .*", f"listen: 127.0.0.1:{self.ports[name]}", file.read_text(), flags=re.MULTILINE
            )
            if name == "gateway":
                body = body.replace("127.0.0.1:9090", f"127.0.0.1:{self.ports['metrics']}").replace(
                    "mcpPageSize: 1\n", "mcpPageSize: 64\n"
                )
                body += "drainDelay: 1s\nshutdownTimeout: 10s\n"
                routes = file.with_name("routes.yaml")
                text = routes.read_text()
                for i, service in enumerate(SERVICES):
                    text = text.replace(f"127.0.0.1:{9443 + i}", f"127.0.0.1:{self.ports[service]}")
                routes.write_text(text)
            else:
                body += "drainDelay: 100ms\n"
            file.write_text(body)
        for sock in allocated:
            sock.close()
        for name in SERVICES:
            self.start(name)
        self.start("gateway", "--auth-mode=local")
        self.metrics()  # Fail early if mutual TLS monitoring is unavailable.
        self.monitor.start()

    def start(self, name, *args):
        if name in self.procs:
            self.procs[name].terminate()
            self.procs[name].wait(timeout=20)
        self.run_id += 1
        with (self.tmp / f"{name}-{self.run_id}.log").open("wb") as log:
            proc = subprocess.Popen(
                [self.bin / name, *args],
                cwd=self.home / name,
                env=self.gateway_env if name == "gateway" else ENV,
                stdout=log,
                stderr=subprocess.STDOUT,
            )
        self.procs[name] = proc
        print(now(), name, *args, flush=True)
        for _ in range(150):
            if proc.poll() is not None:
                raise RuntimeError(name + " failed to start")
            try:
                with (
                    socket.create_connection(("127.0.0.1", self.ports[name]), timeout=2) as tcp,
                    self.tls.wrap_socket(tcp, server_hostname=f"{name}.business.svc.cluster.local") as tls,
                ):
                    tls.sendall(b"GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                    if tls.recv(128).startswith(b"HTTP/1.1 200 "):
                        return
            except OSError:
                pass
            time.sleep(0.1)
        raise RuntimeError(name + " was not ready")

    def close(self):
        self.stop.set()
        if self.monitor.is_alive():
            self.monitor.join(timeout=5)
        for p in self.procs.values():
            if p.poll() is None:
                p.terminate()
        for p in self.procs.values():
            try:
                p.wait(timeout=15)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()

    def metrics(self):
        with self.http.open(f"https://127.0.0.1:{self.ports['metrics']}/metrics", timeout=3) as res:
            lines = res.read().decode().splitlines()
        result = {}
        for line in lines:
            if line.startswith(
                (
                    "go_goroutines ",
                    "go_memstats_heap_alloc_bytes ",
                    "go_gc_duration_seconds_count ",
                    "gateway_requests_total{",
                    "gateway_mcp_tool_calls_total{",
                    "gateway_retries_total{",
                    "gateway_requests_shed_total{",
                    "gateway_retries_suppressed_total{",
                    "gateway_upstream_circuit_",
                )
            ):
                key, value = line.rsplit(" ", 1)
                result[key] = float(value)
        return result

    def sample(self):
        with (self.out / "samples.jsonl").open("w") as output:
            while not self.stop.is_set():
                sample = {"time": now()}
                try:
                    sample["gateway"] = self.metrics()
                    names = {p.pid: n for n, p in self.procs.copy().items() if p.poll() is None}
                    ps = subprocess.check_output(
                        ["ps", "-o", "pid=,rss=,time=", "-p", ",".join(map(str, names))], text=True
                    )
                    usage = {}
                    for row in ps.splitlines():
                        pid, rss, cpu = row.split()
                        seconds = sum(float(v) * 60**n for n, v in enumerate(reversed(cpu.split(":"))))
                        usage[names[int(pid)]] = {"rssKiB": int(rss), "cpuSeconds": seconds, "pid": int(pid)}
                    sample["usage"] = usage
                except (OSError, ValueError, subprocess.CalledProcessError):
                    sample["unavailable"] = True
                print(json.dumps(sample), file=output, flush=True)
                self.stop.wait(1)

    def load(self, name, scenario, levels, duration, warm=2, rate=0, timeout=30):
        path = self.out / (name + ".json")
        with self.print_lock:
            print(now(), name, scenario, levels, flush=True)
        result = subprocess.run(
            [
                self.bin / "loadtest",
                f"--gateway-url=https://127.0.0.1:{self.ports['gateway']}",
                "--http1",
                f"--ca-file={self.client}/ca.crt",
                f"--login-file={self.client}/alex.json",
                f"--scenarios={scenario}",
                f"--concurrencies={levels}",
                f"--duration={duration}s",
                f"--warmup={warm}s",
                f"--timeout={timeout}s",
                f"--open-loop-rps={rate}",
                f"--json-out={path}",
            ],
            env=ENV,
            stdout=subprocess.PIPE,
            text=True,
            check=True,
        )
        with self.print_lock:
            print(result.stdout, end="", flush=True)
        stages = json.loads(path.read_text())["stages"]
        for stage in stages:
            sent = stage["totalRequests"]
            if not sent or sent != stage["successCount"] + stage["errorCount"] + stage.get("shed503Count", 0):
                raise RuntimeError("incomplete request accounting for " + name)
        return stages

    def baseline(self):
        smoke = self.load("smoke", ",".join(SCENARIOS), 1, 0.2, 0)
        if any(s["errorCount"] or not s["successCount"] for s in smoke):
            raise RuntimeError("smoke test failed")
        self.load("mixed", "mixed", "1,8,16,32,64,128,256", 15)
        for scenario in SCENARIOS:
            self.load(scenario, scenario, "1,16,64", 8)
        self.load("login", "rest_auth_login", "1,2,4,8", 8, 1)
        self.load("steady", "mixed", 32, 90, 3, 1000)

    def group(self, name, *calls):
        # Separate load generators keep healthy traffic independent of slow calls.
        # Server counters include warmup. Use zero warmup for exact comparisons.
        before = self.metrics()
        with ThreadPoolExecutor(max_workers=len(calls)) as pool:
            jobs = [pool.submit(self.load, *args) for args in calls]
            for job in jobs:
                job.result()
        self.delta(name, before)

    def delta(self, name, before):
        after = self.metrics()
        counts = {
            key: int(v - before.get(key, 0))
            for key, v in after.items()
            if key.startswith("gateway_") and v != before.get(key, 0)
        }
        save(self.out / ("counts-" + name + ".json"), counts)

    def controls(self, label, *extra):
        self.group(
            label,
            (label + "-profile", "rest_get_profile", 16, 15, 0, 150),
            (label + "-projects", "mcp_call_list_projects", 16, 15, 0, 150),
            *extra,
        )

    def resilience(self):
        self.controls("control")
        self.start("rest-reports", "--pt-delay=500ms")
        self.start("mcp-notes", "--pt-delay=500ms")
        self.group(
            "slow",
            ("slow-rest", "rest_get_report", "8,64,96", 12, 1),
            ("slow-mcp", "mcp_call_get_note", "8,64,96", 12, 1),
        )
        self.controls("rest-full", ("rest-full", "rest_get_report", 256, 15, 0, 400))
        self.controls("mcp-full", ("mcp-full", "mcp_call_get_note", 256, 15, 0, 400))
        self.start("rest-reports", "--pt-delay=22s")
        self.start("mcp-notes", "--pt-delay=17s")
        # Two calls per protocol. The 30s client timeout exceeds both deadlines.
        self.group(
            "deadlines",
            ("rest-deadline", "rest_get_report", 2, 0.5, 0),
            ("mcp-deadline", "mcp_call_get_note", 2, 0.5, 0),
        )
        self.start("mcp-notes")
        self.start("rest-reports", "--pt-fail-every=10")
        self.group("retry", ("retry", "rest_get_report", 32, 12, 0, 100))
        self.start("rest-reports", "--pt-fail-every=3")
        self.group("budget", ("budget", "rest_get_report", 32, 15, 0, 100))
        self.start("rest-reports", "--pt-fail-every=1")
        self.group("outage", ("outage", "rest_get_report", 4, 5, 0, 10))
        self.start("rest-reports")
        # The circuit stays open for 30s even after the target has recovered.
        self.group(
            "open",
            ("open", "rest_get_report", 2, 3, 0, 10),
            ("open-profile", "rest_get_profile", 8, 3, 0, 100),
        )
        # Exercise an actual single-process restart at a stable address.
        before = self.metrics()
        with ThreadPoolExecutor(max_workers=1) as pool:
            job = pool.submit(self.load, "restart", "rollout", 32, 12, 0, 100)
            time.sleep(4)
            self.start("rest-profile")
            job.result()
        self.delta("restart", before)
        time.sleep(16)
        self.group(
            "recovered",
            ("recovered", "rest_get_report", 8, 5, 0, 100),
            ("recovered-mcp", "mcp_call_get_note", 8, 5, 0, 100),
        )
        # A smaller global limit makes this test independent of the target limit.
        config = self.home / "gateway/gateway.yaml"
        config.write_text(config.read_text() + "resilience:\n  maxInflightRequests: 16\n")
        self.start("rest-reports", "--pt-delay=500ms")
        self.start("gateway", "--auth-mode=local")
        self.group("global", ("global", "rest_get_report", 64, 10, 0, 100))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite", choices=["fast", "resilience", "login-memory", "all"], default="all")
    parser.add_argument(
        "--out", type=Path, default=ROOT / "output/minikube" / time.strftime("local-pt-%Y%m%d-%H%M%S")
    )
    args = parser.parse_args()

    def terminate(*_):
        raise SystemExit(143)

    signal.signal(signal.SIGTERM, terminate)
    for name in ("fast", "resilience", "login-default", "login-160MiB"):
        login = name.startswith("login-")
        if args.suite not in ("all", "login-memory" if login else name):
            continue
        with tempfile.TemporaryDirectory() as folder:
            lab = Lab(Path(folder), args.out.resolve() / name, "160MiB" if name == "login-160MiB" else None)
            try:
                lab.setup()
                if login:
                    lab.load("login", "rest_auth_login", "1,2,4,8", 8, 1)
                elif name == "fast":
                    lab.baseline()
                else:
                    lab.resilience()
            finally:
                lab.close()


if __name__ == "__main__":
    main()
