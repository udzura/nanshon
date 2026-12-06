"""Verify the OTLP wire types, observation hierarchy and causal links on Linux."""
import base64
import json
import os
from pathlib import Path
import re
import select
import signal
import subprocess
import tempfile

from integration import CALLS, CLI, PAYLOAD, trace
from process_tree import build_workload, capture_tree, expected_names


def attributes(item):
    result = {}
    for kv in item["attributes"]:
        key, value = kv["key"], kv["value"]
        assert key not in result and len(value) == 1
        field, raw = next(iter(value.items()))
        if field == "intValue":
            assert isinstance(raw, str) and re.fullmatch(r"-?[0-9]+", raw)
            result[key] = int(raw)
        elif field == "bytesValue":
            result[key] = base64.b64decode(raw, validate=True)
        else:
            result[key] = raw
    return result


def check_trace(requests):
    spans = []
    for request in requests:
        for resource in request["resourceSpans"]:
            assert attributes(resource["resource"])["service.name"] == "nanshon"
            for scope in resource["scopeSpans"]:
                assert scope["scope"]["name"] == "nanshon"
                spans.extend(scope["spans"])
    trace_ids = {s["traceId"] for s in spans}
    assert len(trace_ids) == 1
    trace_id = trace_ids.pop()
    assert re.fullmatch(r"[0-9a-f]{32}", trace_id) and int(trace_id, 16)
    by_id = {s["spanId"]: s for s in spans}
    assert len(spans) == len(by_id)
    roots = [s for s in spans if "parentSpanId" not in s]
    assert len(roots) == 1 and roots[0]["name"] == "nanshon capture"
    root = roots[0]
    for span in spans:
        assert re.fullmatch(r"[0-9a-f]{16}", span["spanId"]) and int(span["spanId"], 16)
        assert span["kind"] == 1
        for key in ("startTimeUnixNano", "endTimeUnixNano"):
            assert re.fullmatch(r"[0-9]+", span[key])
        assert int(root["startTimeUnixNano"]) <= int(span["startTimeUnixNano"])
        assert int(span["startTimeUnixNano"]) <= int(span["endTimeUnixNano"]) <= int(root["endTimeUnixNano"])
        path = set()
        node = span
        while "parentSpanId" in node:
            assert node["spanId"] not in path
            path.add(node["spanId"])
            node = by_id[node["parentSpanId"]]
        assert node is root
        for link in span.get("links", []):
            assert link["traceId"] == trace_id and link["spanId"] in by_id
    return spans, by_id


def thread_label(tid, program, comm):
    return f"thread {tid} ({program})" if comm == program else f"thread {tid} ({program} / {comm})"


def check_syscalls():
    pid, output = trace("--format", "otlp-json", "-e", CALLS)
    spans, by_id = check_trace(map(json.loads, output.splitlines()))
    program = Path("/proc/self/exe").readlink().name
    calls = [(s, attributes(s)) for s in spans if s["name"] in CALLS.split(",")]
    assert {s["name"] for s, a in calls} == set(CALLS.split(","))
    for span, a in calls:
        parent = by_id[span["parentSpanId"]]
        assert a["process.executable.name"] == program and a["thread.name"]
        assert parent["name"] == thread_label(a["thread.id"], program, attributes(parent)["thread.name"])
        assert by_id[parent["parentSpanId"]]["name"] == f"process {pid} ({program})"
        assert a["process.pid"] == pid
        args = a["nanshon.syscall.args"]["values"]
        assert len(args) == 6 and all(re.fullmatch(r"0x[0-9a-f]{1,16}", v["stringValue"]) for v in args)
        if "error.type" in a:
            assert span["status"] == {"code": 2, "message": a["error.type"]}
        else:
            assert "status" not in span
    assert any(a.get("nanshon.syscall.data") == (PAYLOAD + b"x" * 300)[:256]
               and a["nanshon.syscall.truncated"] is True and a["nanshon.syscall.count"] == str(len(PAYLOAD) + 300)
               for s, a in calls)
    assert any(a.get("nanshon.syscall.path") == b"/dev/null" and a["nanshon.syscall.mode"] == 0o640 for s, a in calls)
    assert any(a.get("error.type") == "EFAULT" and "nanshon.syscall.path" not in a for s, a in calls)
    assert any(a.get("nanshon.syscall.return") == -9 and a["error.type"] == "EBADF" for s, a in calls)
    assert any(a.get("nanshon.syscall.noreturn") is True and "nanshon.syscall.return" not in a for s, a in calls)
    _, empty = trace("--otlp-json", "-e", "close", "-Z", "--min-duration", "1s")
    assert empty == ""


def check_tree(workload, include_forks):
    flags = ["-f"] if include_forks else ["-f", "-e", "write"]
    marks, requests, _, _ = capture_tree(workload, flags, follow=True, output_format="--otlp-json")
    spans, by_id = check_trace(requests)
    markers = {}
    for span in spans:
        if span["name"] == "write":
            data = attributes(span)["nanshon.syscall.data"]
            markers[data.decode().split()[0]] = span
    assert markers.keys() == marks.keys()
    creators = {"short": "worker", "spawned": "worker", "vfork-child": "worker", "branch": "root",
                "after-leader": "surviving-thread", "grandchild": "branch",
                "exec-thread": "grandchild", "after-exec": "grandchild"}
    for label, span in markers.items():
        pid, tid = marks[label]
        thread = by_id[span["parentSpanId"]]
        process = by_id[thread["parentSpanId"]]
        program, comm = expected_names(workload, label)
        for observed in (span, thread):
            a = attributes(observed)
            assert (a["process.executable.name"], a["thread.name"]) == (program, comm), label
        assert thread["name"] == thread_label(tid, program, comm)
        latest_program = expected_names(workload, "after-exec")[0] if pid == marks["after-exec"][0] else workload.name
        assert process["name"] == f"process {pid} ({latest_program})"
        assert attributes(process)["process.executable.name"] == latest_program
        assert "thread.name" not in attributes(process)
        if label in ("grandchild", "after-exec"):
            assert attributes(by_id[process["parentSpanId"]])["process.pid"] == marks["branch"][0]
        if label not in creators:
            assert "links" not in thread and "nanshon.creator.tid" not in attributes(thread)
            continue
        a = attributes(thread)
        assert (a["nanshon.creator.pid"], a["nanshon.creator.tid"]) == marks[creators[label]]
        if not include_forks:
            assert "links" not in thread and "nanshon.creator.syscall_start_ns" not in a
            continue
        link, = thread["links"]
        source = by_id[link["spanId"]]
        src = attributes(source)
        assert source["name"] in {"fork", "vfork", "clone", "clone3"}
        assert a["nanshon.creator.syscall_start_ns"] == src["nanshon.syscall.start_ns"]
        assert (src["process.pid"], src["thread.id"]) == marks[creators[label]]
        if label == "vfork-child":
            assert spans.index(span) < spans.index(source)
        if label == "grandchild":
            assert spans.index(source) < spans.index(span)


def check_stream_and_stop():
    with subprocess.Popen([CLI, "-p", str(os.getpid()), "--format=otlp-json", "-e", "write"],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0) as tracer:
        try:
            assert select.select([tracer.stderr], [], [], 10)[0] and b"attached" in tracer.stderr.readline()
            with open(os.devnull, "wb", buffering=0) as sink:
                sink.write(b"live")
            assert select.select([tracer.stdout], [], [], 5)[0], "first span did not stream"
            first = tracer.stdout.readline()
            tracer.send_signal(signal.SIGTERM)
            tail, stats = tracer.communicate(timeout=5)
            assert tracer.returncode == 0 and b"ring_lost=0" in stats
            spans, _ = check_trace(map(json.loads, (first + tail).splitlines()))
            pid = os.getpid()
            program = Path("/proc/self/exe").readlink().name
            comm = Path("/proc/thread-self/comm").read_text().removesuffix("\n")
            assert [s["name"] for s in spans] == [
                "write", thread_label(pid, program, comm), f"process {pid} ({program})", "nanshon capture"
            ]
        finally:
            if tracer.poll() is None:
                tracer.kill()


def main():
    check_syscalls()
    check_stream_and_stop()
    with tempfile.TemporaryDirectory() as directory:
        workload = build_workload(directory)
        check_tree(workload, include_forks=True)
        check_tree(workload, include_forks=False)
    for args, message in [(["--json", "--otlp-json"], b"conflicting output formats"),
                          (["--format", "other"], b"unknown output format")]:
        result = subprocess.run([CLI, "-p", str(os.getpid()), *args], capture_output=True, timeout=3)
        assert result.returncode != 0 and message in result.stderr and not result.stdout
    print("nanshon OTLP/JSON tests passed")


if __name__ == "__main__":
    main()
