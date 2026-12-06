"""Live process-tree tests. Pipes define the attach and root-exit boundaries."""
import json
import os
from pathlib import Path
import re
import select
import signal
import subprocess
import tempfile
import time

CLI = Path("build/bin/nanshon")
AFTER_EXEC = "after-exec-日本語-with-a-long-name"


def build_workload(directory):
    workload = Path(directory) / "tree_workload"
    subprocess.run(["cc", "-pthread", "-O2", "test/tree_workload.c", "-o", workload], check=True)
    os.link(workload, workload.with_name(AFTER_EXEC))
    return workload


def expected_names(workload, label):
    if label == "after-exec":
        basename = AFTER_EXEC.encode()
        return basename[:31].decode(errors="replace"), basename[:15].decode(errors="replace")
    if label == "spawned":
        return workload.name, workload.name
    if label in {"root", "branch", "grandchild", "exec-thread"}:
        return workload.name, "root ) worker"
    return workload.name, "io-worker"


def wait_for_bootstrap(stream):
    # Read unbuffered so select sees every readiness message.
    expected = {"ready-existing-grandchild", "ready-existing-child", "ready-worker"}
    while expected:
        assert select.select([stream], [], [], 5)[0], "bootstrap timed out"
        expected.remove(stream.readline().decode().split()[0])


def capture_tree(workload, flags, *, follow, output_format):
    start_r, start_w = os.pipe()
    tail_r, tail_w = os.pipe()
    root = subprocess.Popen([workload, str(start_r), str(tail_r), workload.with_name(AFTER_EXEC)],
                            pass_fds=(start_r, tail_r), stdout=subprocess.PIPE, bufsize=0,
                            start_new_session=True)
    os.close(start_r)
    os.close(tail_r)
    tracer = None
    try:
        wait_for_bootstrap(root.stdout)
        wall_before = time.time_ns()
        tracer = subprocess.Popen([CLI, "-p", str(root.pid), output_format, *flags],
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
        wall_after = time.time_ns()
        assert tracer.returncode == 0 and b"ring_lost=0 state_lost=0" in stats and b"tree_lost=0" in stats, stats
        marks = {}
        for line in root.stdout.read().decode().splitlines():
            label, pid, tid = line.split()
            marks[label] = (int(pid), int(tid))
        rows = [json.loads(line) for line in output.splitlines()]
        return marks, rows, wall_before, wall_after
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


def run_tree(workload, flags, *, follow, quiet=False):
    marks, rows, wall_before, wall_after = capture_tree(workload, flags, follow=follow, output_format="--json")
    if quiet:
        assert not rows
        return
    interesting = {r["data"].split()[0]: r for r in rows if r["syscall"] == "write"}
    expected = set(marks) if follow else {"root", "worker"}
    assert set(interesting) == expected, (interesting.keys(), expected)
    for label, row in interesting.items():
        assert (row["pid"], row["tid"]) == marks[label], (label, row)
        assert (row["program_name"], row["thread_name"]) == expected_names(workload, label), (label, row)
    root_pid = marks["root"][0]
    assert marks["worker"][0] == root_pid and marks["worker"][1] != root_pid
    assert marks["grandchild"][0] == marks["exec-thread"][0] == marks["after-exec"][0]
    assert marks["exec-thread"][1] != marks["after-exec"][1]
    check_session(rows, interesting["root"], wall_before, wall_after)
    return interesting, rows


def check_session(rows, root, wall_before, wall_after):
    assert re.fullmatch(r"[0-9a-f]{32}", root["trace_id"]) and int(root["trace_id"], 16)
    epoch_offset = root["start_unix_ns"] - root["start_ns"]
    for row in rows:
        assert row["trace_id"] == root["trace_id"]
        assert (row["root_pid"], row["root_start_ticks"]) == (root["pid"], root["process_start_ticks"])
        assert row["start_unix_ns"] - row["start_ns"] == epoch_offset
        assert wall_before <= row["start_unix_ns"] <= row["end_unix_ns"] <= wall_after
        assert row["end_unix_ns"] - row["start_unix_ns"] == row["duration_ns"]
        assert row["clock_ticks_per_second"] == os.sysconf("SC_CLK_TCK")
        assert row["thread_start_boottime_ns"] > 0 and row["process_start_ticks"] > 0


def check_lineage(marks, rows, *, forks_selected):
    def process(label):
        r = marks[label]
        return {"pid": r["pid"], "start_ticks": r["process_start_ticks"]}

    assert marks["root"]["parent_process"] is marks["worker"]["parent_process"] is None
    assert process("root") == process("worker")
    assert process("surviving-thread") == process("existing-child")
    parents = {"existing-child": "root", "existing-grandchild": "existing-child",
               "surviving-thread": "root", "after-leader": "existing-child",
               "short": "worker", "spawned": "worker", "vfork-child": "worker", "branch": "root",
               "grandchild": "branch", "exec-thread": "branch", "after-exec": "branch"}
    for label, parent in parents.items():
        assert marks[label]["parent_process"] == process(parent), label

    # New threads inherit process ancestry, but have their own creating syscall.
    started_by = {"short": "worker", "spawned": "worker", "vfork-child": "worker", "branch": "root",
                  "after-leader": "surviving-thread",
                  "grandchild": "branch", "exec-thread": "grandchild", "after-exec": "grandchild"}
    calls = {(r["pid"], r["tid"], r["start_ns"]): r for r in rows}
    assert len(calls) == len(rows)
    for label, row in marks.items():
        creator = row["creator"]
        if label not in started_by:
            assert creator is None, label
            continue
        parent = marks[started_by[label]]
        assert (creator["pid"], creator["tid"]) == (parent["pid"], parent["tid"]), label
        start = creator["syscall_start_ns"]
        if forks_selected:
            cause = calls[(creator["pid"], creator["tid"], start)]
            assert cause["syscall"] in {"fork", "vfork", "clone", "clone3"} and start <= row["start_ns"]
        else:
            assert start is None
    assert process("exec-thread") == process("grandchild") == process("after-exec")
    assert marks["after-exec"]["creator"] == marks["exec-thread"]["creator"]
    before = marks["exec-thread"]
    exec_call, = (r for r in rows if r["syscall"] == "execve" and r["tid"] == before["tid"])
    assert (exec_call["program_name"], exec_call["thread_name"]) == (before["program_name"], before["thread_name"])
    assert {r["pid"] for r in rows} == {r["pid"] for r in marks.values()}


def check_collector_exclusion():
    # nanshon is itself a child of the target. Tracing its own writes would
    # generate further writes for every line of JSON delivered.
    with subprocess.Popen([CLI, "-f", "-p", str(os.getpid()), "-e", "write", "--json"],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0) as tracer:
        try:
            assert select.select([tracer.stderr], [], [], 10)[0]
            assert b"attached" in tracer.stderr.readline()
            with open(os.devnull, "wb", buffering=0) as sink:
                sink.write(b"collector-exclusion")
            assert select.select([tracer.stdout], [], [], 5)[0], "marker timed out"
            marker = tracer.stdout.readline()
            tracer.send_signal(signal.SIGINT)
            more, stats = tracer.communicate(timeout=5)
            assert tracer.returncode == 0 and b"tree_lost=0" in stats, stats
            rows = [json.loads(line) for line in (marker + more).splitlines()]
            assert [(r["pid"], r["data"]) for r in rows] == [(os.getpid(), "collector-exclusion")]
        finally:
            if tracer.poll() is None:
                tracer.kill()


def main():
    with tempfile.TemporaryDirectory() as directory:
        workload = build_workload(directory)
        single, _ = run_tree(workload, ["-e", "write"], follow=False)
        filtered, rows = run_tree(workload, ["-f", "-e", "write,execve"], follow=True)
        check_lineage(filtered, rows, forks_selected=False)
        full, rows = run_tree(workload, ["-f"], follow=True)
        check_lineage(full, rows, forks_selected=True)
        assert any(r["syscall"] == "gettid" and r["tid"] == full["root"]["tid"] and
                   r["args"] == [1, 2, 3, 4, 5, 0x123456789abcdef0] for r in rows)
        assert len({m["root"]["trace_id"] for m in (single, filtered, full)}) == 3
        run_tree(workload, ["--follow", "-e", "close", "--failed-only", "--min-duration", "1s"],
                 follow=True, quiet=True)
    check_collector_exclusion()
    print("nanshon process-tree tests passed")


if __name__ == "__main__":
    main()
