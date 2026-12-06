# Process-tree tracing

`nanshon -f -p PID` follows the specified process, its threads, and processes created by any of those tasks. Each new process can in turn create more processes and threads. Once admitted, a task stays in scope across exec, reparenting and the root's exit. The collector excludes itself and its children when attached to one of its own ancestors.

## Attaching to a running tree

1. Ruby opens a process pidfd for the root and reads its start time from field 22 of `/proc/PID/stat`. BPF matches the TGID and the group leader's boot-time start converted to the same clock ticks. The pidfd allows Ruby to check whether the original group is still alive even if Linux recycles the numeric PID. [proc_pid_stat(5)](https://man7.org/linux/man-pages/man5/proc_pid_stat.5.html) and [pidfd_open(2)](https://man7.org/linux/man-pages/man2/pidfd_open.2.html).
2. After attaching the probes, Ruby enables fork tracking and enrolls the root. In follow mode it scans visible process groups in `/proc` one tree level at a time. Each parent group is enrolled before the next scan. A child's PPID identifies its parent group even when a worker thread did the fork. Ruby opens a pidfd and rechecks parentage and liveness before admitting an existing child. The scan costs one pass over visible processes per depth during attach.
3. The kernel fork hook runs before the new task can enter userspace. Forks from an enrolled parent are registered immediately, including during discovery. After discovery, Ruby enables syscall capture and prints the `attached` message. Capture starts at syscall entry. [Linux fork implementation](https://github.com/torvalds/linux/blob/v6.8/kernel/fork.c).

The target runs throughout attach. A branch that exits, becomes invisible in procfs, or is reparented before its parent is enrolled can escape discovery. The capture describes the tree from enrollment onward. Run in the host PID and time namespaces so that procfs, BPF task IDs and timestamps agree.

## Tracking lifetime in BPF

`seeds` holds one identity per initial thread group. Its threads share that entry. `members` holds an entry per newly observed task, keyed by the kernel task pointer. Each fork needs a bounded number of map operations regardless of tree depth. A new process records its creating process as its parent. A new thread inherits the process ancestry and records its own creator. The collector reads membership independently of the syscall filters and ring buffer.

`inflight` pairs syscall entry with exit by the same task pointer. A non-leader thread can take over its leader's TID during exec. The pointer continues to identify its pending syscall, which reports the PID and TID captured at entry. Process start ticks remain stable across that exec. Thread start time and TID describe the thread identity Linux exposes at entry and can change across exec. Task pointers stay inside BPF maps. [Linux exec implementation](https://github.com/torvalds/linux/blob/v6.8/fs/exec.c).

A successful task insertion increments `live_tasks` before the child runs. At task exit, BPF finishes any pending exit syscall, removes the task and decrements the count. The last live thread also retires the group's seed. Ruby polls the seed pidfds, closes them as groups exit, and stops when all seed groups have exited and the tracked task count reaches zero. The last task can therefore produce a record after the root is gone, even if earlier ring records were dropped or every syscall was filtered out. [Linux exit implementation](https://github.com/torvalds/linux/blob/v6.8/kernel/exit.c).

The current capacities are 8,192 seed groups, 32,768 tracked forked tasks, 8,192 in-flight syscalls and a 4 MiB ring. Initial discovery also uses one pidfd per enrolled group and is subject to the collector's open-file limit. Failure to enroll an initial group due to resource exhaustion fails the attach. A failed runtime admission increments `tree_lost` and can hide an entire branch. `ring_lost` counts individual records that could not be queued. The CLI reports these separately at shutdown.

## Syscall records

`Tracer#each_syscall` yields a typed `Nanshon::SyscallRecord` and its `TraceSession`. The text, nanshon JSON Lines and OTLP/JSON outputs consume this same pair.

| JSON fields | Meaning |
| --- | --- |
| `trace_id` | Random, nonzero, 16-byte ID encoded as 32 lowercase hex digits. Shared by all records from one attach. |
| `root_pid`, `root_start_ticks` | Process identity supplied at attach, present even after the root exits. |
| `pid`, `process_start_ticks` | Observed process identity. Start ticks use the same boot-time clock and units as procfs. `clock_ticks_per_second` gives the conversion rate. |
| `tid`, `thread_start_boottime_ns` | Calling thread at entry and its kernel start time in boot-time nanoseconds. |
| `program_name`, `thread_name` | Executable basename (up to 31 bytes) and the calling thread’s Linux `comm` (up to 15 bytes), sampled at syscall entry. An unavailable name is `null`. |
| `parent_process` | Process ancestry at admission, represented by `{pid, start_ticks}`. For a seed, it is the parent seen in procfs. For a new process, it is the process that created it. Reparenting and `CLONE_PARENT` can make the current PPID differ. The root's parent is `null`. |
| `creator` | The task that created this task, represented by `{pid, tid, syscall_start_ns}`. The entire field is `null` when creation was unobserved. The start can be `null` when the task is known but its creating syscall had no captured entry. |
| `start_ns`, `duration_ns` | Kernel monotonic time at entry and elapsed nanoseconds, including time blocked and excluding system suspend. |
| `start_unix_ns`, `end_unix_ns` | Estimated Unix timestamps in nanoseconds. Their difference is exactly `duration_ns`. |

BPF reads the executable dentry name through the task’s `mm->exe_file` and obtains `comm` with `bpf_get_current_comm`. A script can therefore show its interpreter as the executable. An `execve` record identifies its caller, and subsequent syscalls reflect the new image. Names survive task exit in the captured record. The text formatter skips the BPF name lookups. They are UTF-8 display strings with invalid bytes and control characters replaced by `�`. [proc_pid_exe(5)](https://man7.org/linux/man-pages/man5/proc_pid_exe.5.html) and [proc_pid_comm(5)](https://man7.org/linux/man-pages/man5/proc_pid_comm.5.html).

For example, a worker with PID 4100 and TID 4107 calls `clone` at monotonic time 9,001,000 ns. A syscall from the new child carries `"creator":{"pid":4100,"tid":4107,"syscall_start_ns":9001000}`. The creating record can be looked up by `(trace_id, pid, tid, start_ns)`. A `vfork` child can emit records before its creator returns. A name filter may omit the entry, and duration or error filters and ring drops can suppress the creator's eventual record. Consumers must accept both orders and missing references.

## Mapping to OpenTelemetry

Use `--otlp-json` or `--format otlp-json` for a UTF-8 JSON Lines stream. Each line contains `resourceSpans → scopeSpans → spans` and can be submitted as one OTLP/HTTP `ExportTraceServiceRequest`. The resource has `service.name=nanshon` and the instrumentation scope is `nanshon`. All spans in one attach use the session trace ID and have individual nonzero 8-byte span IDs. A capture with zero matching syscalls produces an empty stream. [OTLP file encoding](https://opentelemetry.io/docs/specs/otel/protocol/file-exporter/#json-file-serialization) and [OTLP JSON encoding](https://opentelemetry.io/docs/specs/otlp/#json-protobuf-encoding).

| Span | Parent and duration |
| --- | --- |
| `nanshon capture` | Root for the observed interval, from the earliest exported syscall entry to the latest exit. |
| `process PID (program)` | Child of its known parent process, or of the capture when parent information or group capacity is unavailable. Carries the process birth ticks and any known parent identity. |
| `thread TID (program / thread)` | Child of its process. Uses the TID, boot-time start and available creator identity at syscall entry. A non-leader exec can take over the former leader's TID and start time. |
| Syscall name | Child of its calling thread. Start and end are the session's Unix-nanosecond conversions of the actual entry and exit. A negative kernel error return sets status code 2 and `error.type`. Other results leave status unset. |

`process.executable.name` appears on process, thread and syscall spans when available. `thread.name` appears on thread and syscall spans. Process and thread labels use the names from the exported syscall with the latest entry time for that group. A thread whose name matches the executable shows the name once. An unobserved parent has only its numeric label. Names are display metadata and a rename preserves the grouping keys. [OpenTelemetry process attributes](https://opentelemetry.io/docs/specs/semconv/registry/attributes/process/) and [thread attributes](https://opentelemetry.io/docs/specs/semconv/registry/attributes/thread/).

Process and thread durations cover their own observed syscalls. If a child identifies a parent whose calls were all filtered or absent, a process span marked `nanshon.context_only=true` covers the observed intervals of its direct children. A child can outlive its parent. Group spans are emitted after the ring is drained, so a streaming consumer can receive children before parents. The trace represents one nanshon session. Correlation with an application's distributed trace requires the application's propagated context.

A thread span carries a link to the observed `fork`, `vfork`, `clone` or `clone3` syscall that created its task. The exporter matches the creator PID, TID and monotonic syscall start in either delivery order. It retains the 4,096 most recent successful creation calls for children first observed later. A resolved link stays with the thread. If a creating call was filtered, lost or already evicted before the child was observed, the thread keeps the available creator attributes and omits the link. [OpenTelemetry span links](https://opentelemetry.io/docs/specs/otel/trace/api/#link).

Syscall attributes include `process.pid`, `thread.id`, birth times, the syscall number, its monotonic start, six registers and a signed return when present. Registers are hex strings and read/write byte counts are unsigned decimal strings so all unsigned 64-bit values survive transport. OTLP `intValue` and Unix timestamps are decimal strings. Path and buffer previews use base64 `bytesValue`, including arbitrary binary data. An unreadable preview omits the bytes and sets `nanshon.syscall.unreadable`. A no-return syscall sets `nanshon.syscall.noreturn`.

Per capture the exporter keeps summaries for up to 8,192 observed processes and 8,192 observed threads. A syscall whose thread exceeds the limit attaches to the available process span or directly to the capture. It still carries the caller's IDs and timing. The capture attribute `nanshon.ungrouped_syscalls` counts these fallbacks. Completed syscall payloads are written immediately.

`TraceSession` samples realtime between two host monotonic readings at attach and uses their midpoint to estimate a single clock offset. Convert the start once and add the kernel duration to get the end. Wall-clock adjustments or system suspend during a long session can shift the estimate. Keep the raw monotonic timestamps for duration and causal correlation. Process birth times use a boot-time clock that includes suspend and serve as identities.

## Live verification

`make test` runs the CLI on a native workload with an existing multithreaded tree, short-lived forks, `posix_spawn`, a non-leader exec, a worker that forks after its leader exits, and a grandchild that waits for root exit. Markers from the workload identify the actual PID and TID independently of the tracer. Separate tests filter out all records and stop the consumer while a descendant fills the ring.
