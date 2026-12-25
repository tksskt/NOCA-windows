# SPDX-FileCopyrightText: Copyright (c) 2026 The NOCA Windows port contributors
# SPDX-License-Identifier: Apache-2.0

"""Resident process of a Windows sandbox.

OpenShell ends every process of a ``sandbox exec`` when that exec returns, so a
task cannot be started from one. This process is the main process of the sandbox
instead: it reads start requests from the control folder, which only the host can
write, and starts the agent as its own child.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import tomllib
import urllib.error
import urllib.request

from .hostfs import apply_direct_hosts

POLL_SECONDS = 0.2
LOG_TAIL = 8000
_ID = re.compile(r"[0-9a-f]{32}")


def _write(path: Path, value: dict) -> None:
    partial = path.with_suffix(".partial")
    partial.write_text(json.dumps(value), encoding="utf-8")
    for attempt in range(100):
        try:
            os.replace(partial, path)
            return
        except PermissionError:  # A reader or a virus scanner has the file open.
            if attempt == 99:
                raise
            time.sleep(0.02)


def _start(request: dict, runs: Path) -> tuple[subprocess.Popen, Path]:
    arguments, task = request["arguments"], request["task_id"]
    if not all(isinstance(item, str) for item in [task, *arguments]):
        raise ValueError("start request has an unexpected type")
    if not task or Path(task).name != task or task in {".", ".."} or ":" in task:
        raise ValueError("start request has an unsafe task ID")
    log = runs / task / "agent.log"
    log.parent.mkdir(parents=True, exist_ok=True)
    with log.open("wb") as output:
        process = subprocess.Popen([sys.executable, "-m", "noca_agent", *arguments], stdin=subprocess.DEVNULL,
                                   stdout=output, stderr=subprocess.STDOUT)
    return process, log


class Host:
    """Starts requested agents and records what became of them."""

    def __init__(self, control: Path, work: Path):
        self.requests, self.states, self.runs = control / "launch", work / "launch", work / "runs"
        self.states.mkdir(parents=True, exist_ok=True)
        # The processes of an earlier run ended with it.
        for stale in self.states.glob("*.json"):
            stale.unlink(missing_ok=True)
        self.seen: set[str] = set()
        self.running: dict[str, tuple[subprocess.Popen, Path]] = {}

    def step(self) -> None:
        for path in self.requests.glob("*.json"):
            if path.stem not in self.seen and _ID.fullmatch(path.stem):
                self.seen.add(path.stem)
                self._launch(path)
        for launch, (process, log) in list(self.running.items()):
            code = process.poll()
            if code is not None:
                del self.running[launch]
                _write(self.states / f"{launch}.json",
                       {"pid": process.pid, "running": False, "exit_code": code, "log": str(log)})

    def _launch(self, path: Path) -> None:
        state = self.states / path.name
        try:
            process, log = _start(json.loads(path.read_text(encoding="utf-8")), self.runs)
        except (OSError, ValueError, KeyError, TypeError) as error:
            _write(state, {"pid": 0, "running": False, "exit_code": 1, "error": str(error)})
            return
        self.running[path.stem] = (process, log)
        _write(state, {"pid": process.pid, "running": True, "log": str(log)})


def status(work: Path, launch: str) -> dict:
    """Report a start request; the log is included once the agent has ended."""
    if not _ID.fullmatch(launch):
        raise SystemExit("invalid start request")
    try:
        value = json.loads((work / "launch" / f"{launch}.json").read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {"known": False}
    result = {"known": True, "pid": value["pid"], "running": value["running"]}
    if not value["running"]:
        result["output"] = value.get("error", "")
        if "log" in value:
            result["output"] = Path(value["log"]).read_bytes()[-LOG_TAIL:].decode("utf-8", "replace")
    return result


def probe(config: Path, model: str) -> str:
    """Send one request to the model router, as the agent would."""
    settings = tomllib.loads(config.read_text(encoding="utf-8"))["models"]["default"]
    body = {"model": model, "messages": [{"role": "user", "content": "ping"}], "max_tokens": 5}
    request = urllib.request.Request(
        settings["base_url"] + "/chat/completions", data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json", "Authorization": "Bearer " + settings["api_key"]})
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        raise SystemExit(f"the router answered {error.code}") from None
    except OSError as error:
        raise SystemExit(f"the router cannot be reached: {error}") from None


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--control", type=Path)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--status", metavar="REQUEST")
    parser.add_argument("--probe", type=Path, metavar="CONFIG")
    parser.add_argument("--model")
    options = parser.parse_args()
    apply_direct_hosts()
    if options.probe is not None:
        print(probe(options.probe, options.model))
        return
    if options.status is not None:
        print(json.dumps(status(options.work, options.status)))
        return
    if options.control is None:
        parser.error("--control is required")
    host = Host(options.control, options.work)
    while True:
        host.step()
        time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    main()
