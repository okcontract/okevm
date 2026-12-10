#!/usr/bin/env python3
# Copyright (C) 2026 OKcontract Pte. Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Exercise the installed Solidity runner against a fresh two-block chain."""

import json
from pathlib import Path
import queue
import re
import subprocess
import sys
import threading
import urllib.request


def watch_node(stream, ready):
    # Drain request logs while the suite runs. Anvil prints its ephemeral port at startup.
    for line in stream:
        match = re.search(r"Listening on 127\.0\.0\.1:(\d+)", line)
        if match:
            ready.put(f"http://127.0.0.1:{match[1]}")
    ready.put(None)


def rpc(url, method, params):
    request = urllib.request.Request(
        url, json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode(),
        {"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        result = json.load(response)
    if "error" in result:
        raise RuntimeError(f"{method} failed: {result['error']}")
    return result["result"]


def check(compiler, project, url, trusted):
    command = [compiler, "test", "--base-path", project, "--no-cache", "--json",
               "--test-env", f"OKEVM_TEST_RPC={url}"]
    if trusted:
        command.append("--trust-fork-rpc")
    result = subprocess.run(command, capture_output=True, text=True, timeout=90)
    if result.returncode:
        raise RuntimeError(f"Fork suite failed\n{result.stderr}\n{result.stdout}")
    report = json.loads(result.stdout)
    tests = report["tests"]
    if len(tests) != 8 or report["summary"]["passed"] != len(tests):
        raise RuntimeError(f"Unexpected fork results: {report}")
    print(f"{len(tests)} Solidity fork tests passed ({'trusted RPC' if trusted else 'proofs'})")


def main():
    compiler, project = (Path(arg).resolve() for arg in sys.argv[1:])
    with subprocess.Popen(
        ["anvil", "--host", "127.0.0.1", "--port", "0", "--chain-id", "31337",
         "--accounts", "1", "--hardfork", "cancun", "--gas-limit", "30000000",
         "--timestamp", "1700000000", "--color", "never"],
        stdout=subprocess.PIPE, text=True,
    ) as node:
        try:
            ready = queue.Queue()
            reader = threading.Thread(target=watch_node, args=(node.stdout, ready), daemon=True)
            reader.start()
            url = ready.get(timeout=15)
            if url is None:
                raise RuntimeError("Anvil exited before it opened its RPC port")
            rpc(url, "evm_setNextBlockTimestamp", [1700000012])
            rpc(url, "evm_mine", [])
            for trusted in (False, True):
                check(compiler, project, url, trusted)
        finally:
            node.kill()
            node.wait()


if __name__ == "__main__":
    main()
