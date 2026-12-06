"""Live process-tree tests. Pipes define the attach and root-exit boundaries."""
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import tempfile
import time

CLI = Path("build/bin/nanshon")


def wait_for_bootstrap(stream):
    # Read unbuffered so select sees every readiness message.
    expected = {"ready-existing-grandchild", "ready-existing-child", "ready-worker"}
    while expected:
        assert select.select([stream], [], [], 5)[0], "bootstrap timed out"
        expected.remove(stream.readline().decode().split()[0])


def run_tree(workload, flags, *, follow, quiet=False):
    start_r, start_w = os.pipe()
    tail_r, tail_w = os.pipe()
    root = subprocess.Popen([workload, str(start_r), str(tail_r)],
                            pass_fds=(start_r, tail_r), stdout=subprocess.PIPE, bufsize=0,
                            start_new_session=True)
    os.close(start_r)
    os.close(tail_r)
    tracer = None
    try:
        wait_for_bootstrap(root.stdout)
        tracer = subprocess.Popen([CLI, "-p", str(root.pid), "--json", *flags],
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        assert select.select([tracer.stderr], [], [], 10)[0], "attach timed out"
        ready = tracer.stderr.readline()
        assert b"attached" in ready, ready
        # The same syscall in an unrelated process must never be delivered.
        subprocess.run(["/bin/echo", "outside"], stdout=subprocess.DEVNULL, check=True)
        os.close(start_w)
        start_w = -1
        assert root.wait(timeout=10) == 0
        if follow:
            # Wait for several poll timeouts with no selected syscall arriving.
            time.sleep(0.35)
            assert tracer.poll() is None, "stopped on root exit"
        else:
            tracer.wait(timeout=5)
        os.close(tail_w)
        tail_w = -1
        output, stats = tracer.communicate(timeout=10)
        assert tracer.returncode == 0 and b"tree_lost=0" in stats, stats
        marks = {}
        for line in root.stdout.read().decode().splitlines():
            label, pid, tid = line.split()
            marks[label] = (int(pid), int(tid))
        rows = [json.loads(line) for line in output.splitlines()]
        if quiet:
            assert not rows
            return
        interesting = {r["data"].split()[0]: r for r in rows if r["syscall"] == "write"}
        expected = set(marks) if follow else {"root", "worker"}
        assert set(interesting) == expected, (interesting.keys(), expected)
        for label, row in interesting.items():
            assert (row["pid"], row["tid"]) == marks[label], (label, row)
        assert marks["worker"][0] == root.pid and marks["worker"][1] != root.pid
        assert marks["grandchild"][0] == marks["exec-thread"][0] == marks["after-exec"][0]
        assert marks["exec-thread"][1] != marks["after-exec"][1]
        return interesting, rows
    finally:
        if tracer and tracer.poll() is None:
            tracer.kill()
            tracer.wait()
        try:
            os.killpg(root.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        root.wait()
        root.stdout.close()
        for fd in (start_w, tail_w):
            if fd >= 0:
                os.close(fd)


def main():
    with tempfile.TemporaryDirectory() as directory:
        workload = Path(directory) / "tree_workload"
        subprocess.run(["cc", "-pthread", "-O2", "test/tree_workload.c", "-o", workload], check=True)
        run_tree(workload, ["-e", "write"], follow=False)
        run_tree(workload, ["-f", "-e", "write,execve"], follow=True)
        run_tree(workload, ["--follow", "-e", "close", "--failed-only", "--min-duration", "1s"],
                 follow=True, quiet=True)
    print("nanshon process-tree tests passed")


if __name__ == "__main__":
    main()
