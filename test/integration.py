"""Live-kernel tests. Run with make test."""
import ctypes
import json
import os
from pathlib import Path
import re
import select
import signal
import subprocess
import sys
import threading
import time

CLI = Path("build/bin/nanshon")
PAYLOAD = b'\x00\xff"\\\n\t\x1b'
CALLS = "openat,read,write,close,getpid,exit_group"


def workload():
    libc = ctypes.CDLL(None)
    print("ready", flush=True)
    os.read(0, 1)
    os.getpid()
    fd = os.open("/dev/null", os.O_WRONLY | os.O_CREAT, 0o640)
    os.write(fd, PAYLOAD + b"x" * 300)
    os.close(fd)
    libc.close(-1)
    libc.openat(-100, ctypes.c_void_p(1), 0)
    libc.openat(-100, b"/proc/self/nanshon-missing", 0)

    # Overlap two blocking reads and release the second one first.
    pipes = [os.pipe(), os.pipe()]
    threads = []
    for r, w in pipes:
        thread = threading.Thread(target=os.read, args=(r, 32))
        thread.start()
        threads.append(thread)
    time.sleep(0.12)
    for index in (1, 0):
        os.write(pipes[index][1], PAYLOAD + bytes([index]))
        threads[index].join()
    os._exit(0)


def trace(*args, interrupt=None):
    with subprocess.Popen([sys.executable, __file__, "target"], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE) as target:
        try:
            assert target.stdout.readline() == b"ready\n"
            with subprocess.Popen([CLI, "-p", str(target.pid), *args], text=True,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE) as tracer:
                try:
                    assert select.select([tracer.stderr], [], [], 10)[0], "attach timed out"
                    ready = tracer.stderr.readline()
                    if "attached" not in ready:
                        target.stdin.close()
                        _, diagnostics = tracer.communicate(timeout=10)
                        raise AssertionError(ready + diagnostics)
                    if interrupt:
                        tracer.send_signal(interrupt)
                    else:
                        target.stdin.write(b"x")
                        target.stdin.flush()
                    stdout, stderr = tracer.communicate(timeout=10)
                    assert tracer.returncode == 0, stderr
                    assert "ring_lost=0 state_lost=0 incomplete=0" in stderr, stderr
                    if interrupt:
                        assert target.poll() is None
                    else:
                        assert target.wait(timeout=2) == 0
                    return target.pid, stdout
                finally:
                    if tracer.poll() is None:
                        tracer.kill()
        finally:
            if target.poll() is None:
                target.kill()


def records(*args):
    pid, stdout = trace("--json", *args)
    rows = [json.loads(line) for line in stdout.splitlines()]
    for row in rows:
        assert row["pid"] == pid and row["start_ns"] > 0 and row["duration_ns"] >= 0
        assert len(row["args"]) == 6
    return rows


def check_overflow(follow):
    # Stop the consumer while the root or its orphaned child fills the 4 MiB ring.
    burst = "import os\nprint('ready', flush=True)\nos.read(0, 1)\n"
    if follow:
        burst += "if os.fork(): os._exit(0)\n"
    burst += "for _ in range(30000): os.getpgid(0)\nos._exit(0)"
    flags = ["-f"] if follow else []
    with subprocess.Popen([sys.executable, "-c", burst], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE) as target:
        try:
            assert target.stdout.readline() == b"ready\n"
            with subprocess.Popen([CLI, "-p", str(target.pid), *flags, "-e", "getpgid"],
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE) as tracer:
                try:
                    assert select.select([tracer.stderr], [], [], 10)[0]
                    assert b"attached" in tracer.stderr.readline()
                    tracer.send_signal(signal.SIGSTOP)
                    os.waitpid(tracer.pid, os.WUNTRACED)
                    target.communicate(b"x", timeout=10)
                    tracer.send_signal(signal.SIGCONT)
                    output, stats = tracer.communicate(timeout=10)
                    assert tracer.returncode == target.returncode == 0, stats
                    dropped = int(re.search(rb"ring_lost=(\d+)", stats)[1])
                    lines = output.splitlines()
                    assert dropped > 0 and len(lines) + dropped == 30000
                    if follow:
                        pid, tid = map(int, re.match(rb"\[(\d+)/(\d+)\] getpgid\(", lines[0]).groups())
                        assert pid == tid and pid != target.pid
                    assert b"state_lost=0 incomplete=0 tree_lost=0" in stats
                finally:
                    if tracer.poll() is None:
                        tracer.kill()
        finally:
            if target.poll() is None:
                target.kill()


def main():
    for args in [[], ["-p", "0"], ["-e", "read,typo"], ["-p", "2147483647"],
                 ["--min-duration", "-1"], ["--min-duration", "4294967296us"]]:
        result = subprocess.run([CLI, *args], capture_output=True, timeout=3)
        assert result.returncode != 0 and result.stderr and not result.stdout

    rows = records("-e", "trace=" + CALLS)
    assert {r["syscall"] for r in rows} == set(CALLS.split(","))
    created = next(r for r in rows if r.get("path") == "/dev/null")
    assert created["dirfd"] == -100 and created["mode"] == 0o640 and "O_CREAT" in created["flags"]
    written = next(r for r in rows if r.get("truncated"))
    assert written["data"].encode("latin1") == (PAYLOAD + b"x" * 300)[:256]
    assert written["count"] == written["ret"] == len(PAYLOAD) + 300
    fault = next(r for r in rows if r.get("unreadable"))
    assert fault["path"] is None and fault["errno_name"] == "EFAULT"
    assert any(r["ret"] == -9 and r.get("fd") == -1 for r in rows)
    assert rows[-1]["syscall"] == "exit_group" and rows[-1]["ret"] is None

    slow = records("-e", "read", "--min-duration", "30ms")
    assert len(slow) == 2 and len({r["tid"] for r in slow}) == 2
    for index, row in zip((1, 0), slow):
        assert row["syscall"] == "read" and row["tid"] != row["pid"]
        assert row["duration_ns"] >= 30_000_000 and row["count"] == 32
        assert row["data"].encode("latin1") == PAYLOAD + bytes([index])

    failed = records("--failed-only", "-e", "openat", "-e", "close")
    assert {r["errno_name"] for r in failed} == {"ENOENT", "EFAULT", "EBADF"}
    assert not records("-Z", "--min-duration", "1s")
    _, text = trace()
    assert 'openat(AT_FDCWD, "/dev/null", O_WRONLY|O_CREAT' in text
    assert 'close(-1) = -1 EBADF' in text and r'\x00\xff\"\\\n\t\x1b' in text
    assert re.search(r"getpid\(0x.*\) = \d+ <\d+\.\d{9}>", text)
    trace(interrupt=signal.SIGINT)
    trace(interrupt=signal.SIGTERM)
    check_overflow(follow=False)
    check_overflow(follow=True)
    print("nanshon live tests passed")


if __name__ == "__main__":
    if len(sys.argv) > 1:
        workload()
    else:
        main()
