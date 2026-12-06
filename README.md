# nanshon

Trace system calls from a running Linux process and its threads. Add `-f` to follow its descendants, including children that outlive the process you attach to. The BPF program matches entry and exit per task and filters calls before sending completed records to Ruby. The CLI uses [Melocore v0.3.0](https://github.com/udzura/melocore/releases/tag/v0.3.0).

## Build

Build on the target architecture with Spinel, the Melocore v0.3.0 CLI, GNU Make 4.3+, Python 3.9+, a native C compiler, Linux headers, libbpf development files and Clang with the BPF target. Place `spin` and `melocore` on PATH or set `SPIN` and `MELOCORE` when running Make. `make test` also uses the `spinel` compiler from the same distribution, configurable with `SPINEL`.

```sh
make
sudo ./build/bin/nanshon -p 1234
```

`make` runs `make generate` and `spin build`. Native Linux headers supply syscall numbers, errno names and open flags. The executable embeds the BPF object. Run it on a matching Linux ABI with kernel BTF, syscall tracepoints, libbpf 1.x, glibc 2.36+ and permission to load and attach BPF programs. GitHub Actions runs the live test suite on native x86-64 and arm64 Ubuntu 24.04 runners for each pull request and each push to `main`. Run in the host PID and time namespaces, with the host procfs mounted at `/proc`. Pass a process ID (TGID).

## Filter and format

```sh
sudo ./build/bin/nanshon -p 1234 -e openat,read,write,close
sudo ./build/bin/nanshon -p 1234 -e trace=read,write --min-duration 10ms
sudo ./build/bin/nanshon -p 1234 --failed-only --json > failures.jsonl
sudo ./build/bin/nanshon -f -p 1234 -e openat,execve --json > tree.jsonl
sudo ./build/bin/nanshon -f -p 1234 --otlp-json > trace.otlp.jsonl
```

- `-f`, `--follow` or `--follow-forks` includes descendants visible at attach and follows new processes and threads created by any traced task. The default traces the specified process and its threads.
- `-e` accepts comma-separated syscall names and can be repeated. The default includes all calls.
- `--min-duration` accepts a nonnegative integer in `us`, `ms` or `s`. A bare number means milliseconds. The threshold is inclusive.
- `--failed-only` or `-Z` keeps raw kernel returns from -4095 through -1. All filters apply together.
- `--json` or `--jsonl` writes one nanshon syscall record per line.
- `--otlp-json` streams OpenTelemetry spans to stdout. Each line is a complete OTLP/JSON trace request. `--format` accepts `text`, `json` and `otlp-json`. Status and loss counts go to stderr.

Text output includes the TID, arguments, result and elapsed seconds. With `-f` each line starts with `[PID/TID]`.

```text
[1234] openat(AT_FDCWD, "/tmp/missing", O_RDONLY) = -1 ENOENT <0.000015270>
```

`openat` shows the path, directory FD, flags and creation mode when applicable. `write` previews the requested bytes at entry. `read` previews the bytes returned at exit. `close` shows the FD. Other calls show six raw register values. Numbers absent from the build headers appear as `sys_NUMBER`.

JSON includes `pid`, `tid`, `syscall`, `nr`, six unsigned `args`, the signed kernel `ret`, `errno`, `errno_name`, monotonic `start_ns` and `duration_ns`. `pid` and `tid` identify the caller at syscall entry. `program_name` is the executable basename and `thread_name` is the calling thread’s Linux name (`comm`). Either can be `null`. All records from one attach share a `trace_id` and carry the root identity, process ancestry, task creation information when observed, and Unix timestamps. The four decoded calls include named arguments. `exit` and `exit_group` end at task exit and have a null return. JSON readers need 64-bit integer precision to preserve raw register values. [JSON field reference and span mapping](docs/process-tree.md#syscall-records).

Paths are limited to 255 bytes and buffers to 256 bytes. A path that fills the preview is marked as potentially truncated. JSON uses `truncated` and `unreadable` flags. Each character in `path` or `data` represents one byte, including NUL and invalid UTF-8. In Python, `row["data"].encode("latin1")` recovers the original preview.

## OpenTelemetry output

With `--otlp-json`, a trace contains a capture span, process spans, thread spans and individual syscall spans. Syscalls stream as they complete. nanshon emits the process and thread spans on normal exit, Ctrl-C or SIGTERM. Keep `clone` and related calls in scope to see links to the syscall that created a task.

A viewer such as `otel-oneshot trace.otlp.jsonl` shows labels like `process 2322 (codex)` and `thread 2326 (codex / io-worker)`. Each syscall carries the names captured at entry. The process and thread labels use the most recent observed entry, including after an `exec` or thread rename.

Each line can be posted directly to an OTLP/HTTP traces receiver. This command replays a small capture into a local Collector in one request.

```sh
jq -cs '{resourceSpans: map(.resourceSpans[])}' trace.otlp.jsonl | curl -fsS -H 'Content-Type: application/json' --data-binary @- http://127.0.0.1:4318/v1/traces
```

Configure the receiver with the OTLP HTTP protocol enabled. Long captures can be ingested line by line. [Trace layout, attributes and limits](docs/process-tree.md#mapping-to-opentelemetry).

## Lifecycle and limits

In the default mode, tracing stops when the target process exits. With `-f`, it continues until the last tracked thread of the last tracked process exits. Ctrl-C or SIGTERM stops either mode and leaves the workload running. At shutdown the CLI drains queued records and reports `ring_lost` (ring buffer drops), `state_lost` (failed syscall entry storage), `incomplete` (unreadable argument registers or missing or mismatched exits) and `tree_lost` (failed task registrations). A failed registration can leave a subtree unobserved.

Attach observes a running system. An existing child can exit or be reparented before discovery. Calls already running at attach or still blocked at detach may be absent. Durations include blocking time. Only the native syscall ABI is decoded. [Tracking algorithm, clock semantics and limits](docs/process-tree.md).

`melocore.toml` keeps the per-task `inflight` and `members` maps private to BPF and binds the `events` ring buffer to `struct syscall_record`. Ruby reads the generated fields through `.typed`.

Run `make test` to build and trace live workloads. It covers overlapping reads, binary data, failures, signals, descendant and thread lifetimes, OTLP span relationships and wire types, creator correlation, and forced ring buffer overflows.
