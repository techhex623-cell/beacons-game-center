"""Minimal Stratum-v1 Bitcoin CPU mining client."""

from __future__ import annotations

import argparse
import json
import os
import socket
import sys
import threading
import time
from typing import Any

try:
    from .mining_core import MiningJob, scan_headers
except ImportError:
    from mining_core import MiningJob, scan_headers


class StratumError(RuntimeError):
    pass


class StratumClient:
    def __init__(self, host: str, port: int, timeout: float = 30.0):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.sock: socket.socket | None = None
        self.file = None
        self.next_id = 1
        self.pending: dict[int, dict[str, Any]] = {}
        self.pending_lock = threading.Condition()
        self.send_lock = threading.Lock()
        self.extranonce1 = ""
        self.extranonce2_size = 4
        self.job: MiningJob | None = None
        self.job_lock = threading.Lock()
        self.difficulty = 1.0
        self.stop_event = threading.Event()

    def connect(self) -> None:
        self.sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        self.sock.settimeout(None)
        self.file = self.sock.makefile("rb")

    def close(self) -> None:
        self.stop_event.set()
        if self.file:
            self.file.close()
            self.file = None
        if self.sock:
            self.sock.close()
            self.sock = None

    def send(self, method: str, params: list[Any]) -> int:
        if not self.sock:
            raise StratumError("not connected")
        request_id = self.next_id
        self.next_id += 1
        payload = json.dumps(
            {"id": request_id, "method": method, "params": params},
            separators=(",", ":"),
        ) + "\n"
        with self.send_lock:
            self.sock.sendall(payload.encode("ascii"))
        return request_id

    def request(self, method: str, params: list[Any]) -> Any:
        request_id = self.send(method, params)
        with self.pending_lock:
            self.pending[request_id] = {}
            deadline = time.monotonic() + self.timeout
            while "done" not in self.pending[request_id]:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    del self.pending[request_id]
                    raise StratumError(f"timed out waiting for {method}")
                self.pending_lock.wait(remaining)
            response = self.pending.pop(request_id)
        if "error" in response and response["error"] is not None:
            raise StratumError(str(response["error"]))
        return response.get("result")

    def receive_loop(self) -> None:
        if not self.file:
            return
        while not self.stop_event.is_set():
            try:
                line = self.file.readline()
                if not line:
                    raise StratumError("connection closed")
                message = json.loads(line)
            except (socket.timeout, json.JSONDecodeError, OSError) as exc:
                if not self.stop_event.is_set():
                    print(f"receive error: {exc}", file=sys.stderr, flush=True)
                return

            if "method" in message:
                self.handle_notification(message)
                continue

            request_id = message.get("id")
            if isinstance(request_id, int):
                with self.pending_lock:
                    if request_id in self.pending:
                        self.pending[request_id].update(message)
                        self.pending[request_id]["done"] = True
                        self.pending_lock.notify_all()

    def handle_notification(self, message: dict[str, Any]) -> None:
        method = message["method"]
        params = message.get("params", [])
        if method == "mining.set_difficulty":
            self.difficulty = float(params[0])
        elif method == "mining.notify":
            if len(params) < 9:
                raise StratumError(f"unsupported mining.notify payload: {len(params)} params")
            job = MiningJob(
                job_id=params[0],
                prev_hash=params[1],
                coinbase1=params[2],
                coinbase2=params[3],
                merkle_branches=tuple(params[4]),
                version=params[5],
                bits=params[6],
                ntime=params[7],
                clean_jobs=bool(params[8]),
            )
            with self.job_lock:
                self.job = job
        elif method == "mining.set_extranonce":
            self.extranonce1 = params[0]
            self.extranonce2_size = int(params[1])

    def subscribe(self, user_agent: str) -> None:
        result = self.request("mining.subscribe", [user_agent])
        if not isinstance(result, list) or len(result) < 3:
            raise StratumError("invalid mining.subscribe response")
        self.extranonce1 = result[1]
        self.extranonce2_size = int(result[2])

    def authorize(self, username: str, password: str) -> None:
        result = self.request("mining.authorize", [username, password])
        if result is not True:
            raise StratumError("pool authorization failed")

    def submit_share(self, username: str, job_id: str, extranonce2: str,
                     ntime: str, nonce: int) -> bool:
        result = self.request(
            "mining.submit",
            [username, job_id, extranonce2, ntime, f"{nonce:08x}"],
        )
        return result is True

    def run(self, username: str, password: str, thread_count: int) -> None:
        self.connect()
        self.subscribe("python-cpu-miner/1.0")
        self.authorize(username, password)
        receiver = threading.Thread(target=self.receive_loop, daemon=True)
        receiver.start()

        accepted = 0
        rejected = 0
        stats_lock = threading.Lock()

        def mine(thread_index: int) -> None:
            nonlocal accepted, rejected
            extranonce_width = self.extranonce2_size * 2
            local_extra = thread_index
            while not self.stop_event.is_set():
                with self.job_lock:
                    job = self.job
                if job is None:
                    time.sleep(0.05)
                    continue

                extranonce2 = f"{local_extra:0{extranonce_width}x}"
                for nonce, _header in scan_headers(
                    job, self.extranonce1, extranonce2, thread_index, 0xFFFFFFFF
                ):
                    if self.stop_event.is_set():
                        break
                    try:
                        accepted_share = self.submit_share(
                            username, job.job_id, extranonce2, job.ntime, nonce
                        )
                        with stats_lock:
                            if accepted_share:
                                accepted += 1
                            else:
                                rejected += 1
                        print(
                            f"share {'accepted' if accepted_share else 'rejected'} "
                            f"(accepted={accepted}, rejected={rejected})",
                            flush=True,
                        )
                    except StratumError as exc:
                        print(f"share error: {exc}", file=sys.stderr, flush=True)
                local_extra = (local_extra + thread_count) & 0xFFFFFFFF

        threads = [
            threading.Thread(target=mine, args=(index,), daemon=True)
            for index in range(thread_count)
        ]
        for thread in threads:
            thread.start()
        try:
            while not self.stop_event.is_set():
                time.sleep(0.25)
        except KeyboardInterrupt:
            self.close()
            raise


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Minimal Bitcoin Stratum-v1 CPU miner")
    parser.add_argument("--host", default=os.getenv("STRATUM_HOST"))
    parser.add_argument("--port", type=int, default=int(os.getenv("STRATUM_PORT", "3333")))
    parser.add_argument("--username", default=os.getenv("STRATUM_USERNAME"))
    parser.add_argument("--password", default=os.getenv("STRATUM_PASSWORD", "x"))
    parser.add_argument("--threads", type=int, default=int(os.getenv("CPU_THREADS", "1")))
    args = parser.parse_args()
    if not args.host or not args.username:
        parser.error("--host and --username are required (or set STRATUM_HOST and STRATUM_USERNAME)")
    if args.threads < 1:
        parser.error("--threads must be at least 1")
    return args


def main() -> int:
    args = parse_args()
    client = StratumClient(args.host, args.port)
    try:
        client.run(args.username, args.password, args.threads)
    except KeyboardInterrupt:
        client.close()
        print("\nStopped.", file=sys.stderr)
    except (OSError, json.JSONDecodeError, StratumError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
