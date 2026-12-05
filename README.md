# nanshon

Trace system calls from a running Linux process and its threads. The BPF program matches entry and exit per task and filters calls before sending completed records to Ruby. The CLI uses [Melocore v0.3.0](https://github.com/udzura/melocore/releases/tag/v0.3.0).

## Build

Build on the target architecture with Spinel, the Melocore v0.3.0 CLI, GNU Make 4.3+, Python 3.9+, a native C compiler, Linux headers, libbpf development files and Clang with the BPF target. Place `spin` and `melocore` on PATH or set `SPIN` and `MELOCORE` when running Make.

```sh
make
sudo ./build/bin/nanshon -p 1234
```

`make` runs `make generate` and `spin build`. Native Linux headers supply syscall numbers, errno names and open flags. The executable embeds the BPF object. Run it on a matching Linux ABI with kernel BTF, syscall tracepoints, libbpf 1.x, glibc 2.36+ and permission to load and attach BPF programs. The build targets native arm64 and x86-64, with live tests on arm64. Use the host PID namespace and the process ID (TGID).

## Filter and format

```sh
sudo ./build/bin/nanshon -p 1234 -e openat,read,write,close
sudo ./build/bin/nanshon -p 1234 -e trace=read,write --min-duration 10ms
sudo ./build/bin/nanshon -p 1234 --failed-only --json > failures.jsonl
```

- `-e` accepts comma-separated syscall names and can be repeated. The default includes all calls.
- `--min-duration` accepts a nonnegative integer in `us`, `ms` or `s`. A bare number means milliseconds. The threshold is inclusive.
- `--failed-only` or `-Z` keeps raw kernel returns from -4095 through -1. All filters apply together.
- `--json` or `--jsonl` writes one JSON object per line. Status and loss counts go to stderr.

Text output includes the TID, arguments, result and elapsed seconds.

```text
[1234] openat(AT_FDCWD, "/tmp/missing", O_RDONLY) = -1 ENOENT <0.000015270>
```

`openat` shows the path, directory FD, flags and creation mode when applicable. `write` previews the requested bytes at entry. `read` previews the bytes returned at exit. `close` shows the FD. Other calls show six raw register values. Numbers absent from the build headers appear as `sys_NUMBER`.

JSON includes `pid`, `tid`, `syscall`, `nr`, six unsigned `args`, the signed kernel `ret`, `errno`, `errno_name`, monotonic `start_ns` and `duration_ns`. The four decoded calls include named arguments. `exit` and `exit_group` end at task exit and have a null return. JSON readers need 64-bit integer precision to preserve raw register values.

Paths are limited to 255 bytes and buffers to 256 bytes. A path that fills the preview is marked as potentially truncated. JSON uses `truncated` and `unreadable` flags. Each character in `path` or `data` represents one byte, including NUL and invalid UTF-8. In Python, `row["data"].encode("latin1")` recovers the original preview.

## Lifecycle and limits

Tracing stops on process exit, Ctrl-C or SIGTERM. The CLI drains queued records and reports ring buffer drops (`ring_lost`), failed entry storage (`state_lost`) and entries with a missing or mismatched exit (`incomplete`). Calls already running at attach or still blocked at detach may be absent. Durations include blocking time. Child processes and compatibility ABIs are outside the current scope.

`melocore.toml` keeps the per-task `inflight` map private to BPF and binds the `events` ring buffer to `struct syscall_record`. Ruby reads the generated fields through `.typed`.

Run `make test` to build and exercise the CLI against live processes, overlapping reads, binary data, failures, signals and a forced ring buffer overflow.
