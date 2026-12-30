#!/usr/bin/env python3
"""Keep the TLS endpoint stable while replacing a local rest-profile process."""

import json
import selectors
import shutil
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from local_pt import ENV, Lab, now, save


class Relay(socketserver.BaseRequestHandler):
    # One destination per TCP connection. The Gateway and demo still do mTLS.
    def handle(self):
        with (
            socket.create_connection(("127.0.0.1", self.server.port), timeout=3) as upstream,
            selectors.DefaultSelector() as poll,
        ):
            upstream.settimeout(None)
            poll.register(self.request, selectors.EVENT_READ, upstream)
            poll.register(upstream, selectors.EVENT_READ, self.request)
            while True:
                for key, _ in poll.select():
                    data = key.fileobj.recv(65536)
                    if not data:
                        return
                    key.data.sendall(data)


class Overlap(Lab):
    def start(self, name, *args):
        if name == "gateway":
            self.relay.port = self.ports["rest-profile"]
            path = self.home / name / "gateway.yaml"
            old = f"127.0.0.1:{self.relay.port}"
            new = f"127.0.0.1:{self.relay.server_address[1]}"
            assert old in path.read_text()
            path.write_text(path.read_text().replace(old, new))
        super().start(name, *args)

    def switch(self):
        src = self.home / "rest-profile"
        dst = self.home / "replacement"
        shutil.copytree(src, dst)
        with socket.socket() as tmp:
            tmp.bind(("127.0.0.1", 0))
            new = tmp.getsockname()[1]
        cfg = dst / "rest-profile.yaml"
        cfg.write_text(cfg.read_text().replace(f"127.0.0.1:{self.relay.port}", f"127.0.0.1:{new}"))
        with (self.tmp / "replacement.log").open("wb") as log:
            self.procs["replacement"] = subprocess.Popen(
                [self.bin / "rest-profile"], cwd=dst, env=ENV, stdout=log, stderr=subprocess.STDOUT
            )
        for _ in range(60):
            try:
                with (
                    socket.create_connection(("127.0.0.1", new), timeout=2) as tcp,
                    self.tls.wrap_socket(
                        tcp, server_hostname="rest-profile.business.svc.cluster.local"
                    ) as tls,
                ):
                    tls.sendall(b"GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                    if tls.recv(128).startswith(b"HTTP/1.1 200 "):
                        self.relay.port = new
                        print(now(), "Replacement ready. Switching new connections.")
                        self.procs["rest-profile"].terminate()
                        self.procs["rest-profile"].wait(timeout=15)
                        return
            except OSError:
                pass
            time.sleep(0.1)
        raise RuntimeError("replacement was not ready")

    def check(self):
        before = self.metrics()
        with ThreadPoolExecutor(max_workers=1) as pool:
            job = pool.submit(self.load, "overlap", "rollout", 32, 12, 0, 100)
            time.sleep(4)
            self.switch()
            job.result()
        self.delta("overlap", before)
        serving = {}
        for label, file in [
            ("old", next(self.tmp.glob("rest-profile*.log"))),
            ("new", self.tmp / "replacement.log"),
        ]:
            with file.open() as stream:
                serving[label] = sum(
                    1
                    for line in stream
                    if '"operation":"GET /profile"' in line and json.loads(line)["outcome"] == "success"
                )
        if not all(serving.values()):
            raise RuntimeError("both instances must serve requests")
        save(self.out / "served.json", serving)


if __name__ == "__main__":
    with (
        tempfile.TemporaryDirectory() as folder,
        socketserver.ThreadingTCPServer(("127.0.0.1", 0), Relay) as server,
    ):
        server.daemon_threads = True
        threading.Thread(target=server.serve_forever, daemon=True).start()
        lab = Overlap(Path(folder), Path(sys.argv[1]).resolve() / "overlap")
        lab.relay = server
        try:
            lab.setup()
            lab.check()
        finally:
            lab.close()
            server.shutdown()
