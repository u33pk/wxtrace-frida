#!/usr/bin/env python3
"""
wxtrace-frida CLI

Usage:
    wxtrace_frida.py self-test [--device SERIAL] [--out PATH]
    wxtrace_frida.py inject --pid PID [--device SERIAL] [--out PATH]
"""

import argparse
import os
import subprocess
import sys
import time
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent.parent
BUILD_DIR = SCRIPT_DIR / "build"
REMOTE_DIR = "/data/local/tmp"
REMOTE_TRACE_PREFIX = "/data/local/tmp/wxtrace_"


def run(cmd, check=True, capture=False):
    """Run a shell command via subprocess."""
    kw = {"shell": isinstance(cmd, str), "check": check}
    if capture:
        kw["capture_output"] = True
        kw["text"] = True
    return subprocess.run(cmd, **kw)


def adb_base(device=None):
    base = ["adb"]
    if device:
        base += ["-s", device]
    return base


def adb_cmd(args, device=None):
    return adb_base(device) + args


def push_files(device=None):
    """Push agent.so and test_runner to device."""
    run(adb_cmd(["push", str(BUILD_DIR / "agent.so"), f"{REMOTE_DIR}/"], device))
    run(adb_cmd(["push", str(BUILD_DIR / "test_runner"), f"{REMOTE_DIR}/"], device))
    run(adb_cmd(["shell", f"chmod 755 {REMOTE_DIR}/test_runner {REMOTE_DIR}/agent.so"], device))


def pull_trace(pid, out_path, device=None):
    """Pull trace file from device."""
    remote = f"{REMOTE_TRACE_PREFIX}{pid}.trace"
    run(adb_cmd(["pull", remote, str(out_path)], device), check=False)


def self_test(args):
    if not (BUILD_DIR / "agent.so").exists():
        print("[-] agent.so not found. Run ./build.sh first.", file=sys.stderr)
        return 1

    push_files(args.device)

    print("[*] Starting self-test runner on device...")
    proc = subprocess.Popen(
        adb_cmd(["shell", f"LD_LIBRARY_PATH={REMOTE_DIR} {REMOTE_DIR}/test_runner"], args.device),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    # Wait a moment for process to start and log its pid.
    time.sleep(1.0)

    # Read stderr to get pid.
    stderr_data = ""
    try:
        stdout, stderr = proc.communicate(timeout=10)
        stderr_data = stderr
    except subprocess.TimeoutExpired:
        pass

    pid = None
    for line in stderr_data.splitlines():
        if "pid=" in line:
            try:
                pid = int(line.split("pid=")[1].split()[0])
            except ValueError:
                pass

    if pid is None:
        print("[-] Could not determine test_runner pid from stderr:", stderr_data, file=sys.stderr)
        proc.kill()
        return 1

    print(f"[+] test_runner pid={pid}")

    # Wait for workload + sleep to finish.
    try:
        proc.wait(timeout=15)
    except subprocess.TimeoutExpired:
        print("[-] test_runner did not finish in time, killing", file=sys.stderr)
        proc.kill()

    out_path = Path(args.out) if args.out else Path(f"wxtrace_{pid}.trace")
    pull_trace(pid, out_path, args.device)

    if out_path.exists():
        size = out_path.stat().st_size
        print(f"[+] Trace pulled: {out_path} ({size} bytes, {size // 288} slots)")
        return 0
    else:
        print("[-] Failed to pull trace file", file=sys.stderr)
        return 1


def inject(args):
    if not (BUILD_DIR / "loader").exists() or not (BUILD_DIR / "agent.so").exists():
        print("[-] loader or agent.so not found. Run ./build.sh first.", file=sys.stderr)
        return 1

    run(adb_cmd(["push", str(BUILD_DIR / "loader"), f"{REMOTE_DIR}/"], args.device))
    run(adb_cmd(["push", str(BUILD_DIR / "agent.so"), f"{REMOTE_DIR}/"], args.device))
    run(adb_cmd(["shell", f"chmod 755 {REMOTE_DIR}/loader {REMOTE_DIR}/agent.so"], args.device))

    remote_so = f"{REMOTE_DIR}/agent.so"
    loader_cmd = f"{REMOTE_DIR}/loader {args.pid} {remote_so} trace_agent_init"

    print(f"[*] Injecting agent into pid {args.pid}...")
    result = run(adb_cmd(["shell", loader_cmd], args.device), check=False, capture=True)
    if result.returncode != 0:
        print(f"[-] loader failed:\n{result.stderr}", file=sys.stderr)
        return 1
    print(result.stdout)

    # Give the agent a moment to set up stalking.
    print("[*] Waiting for agent to initialize...")
    time.sleep(1.5)

    out_path = Path(args.out) if args.out else Path(f"wxtrace_{args.pid}.trace")
    pull_trace(args.pid, out_path, args.device)

    if out_path.exists():
        size = out_path.stat().st_size
        print(f"[+] Trace pulled: {out_path} ({size} bytes, {size // 288} slots)")
        return 0
    else:
        print("[-] Failed to pull trace file", file=sys.stderr)
        return 1


def main():
    parser = argparse.ArgumentParser(description="wxtrace-frida control CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_self = sub.add_parser("self-test", help="Run self-test and pull trace")
    p_self.add_argument("--device", default=None, help="adb device serial")
    p_self.add_argument("--out", default=None, help="local output trace path")

    p_inj = sub.add_parser("inject", help="Inject agent into running process")
    p_inj.add_argument("--pid", type=int, required=True, help="target pid")
    p_inj.add_argument("--device", default=None, help="adb device serial")
    p_inj.add_argument("--out", default=None, help="local output trace path")

    args = parser.parse_args()

    if args.command == "self-test":
        return self_test(args)
    elif args.command == "inject":
        return inject(args)
    else:
        parser.print_help()
        return 1


if __name__ == "__main__":
    sys.exit(main())
