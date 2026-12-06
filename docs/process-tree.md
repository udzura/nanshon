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

`Tracer#each_syscall` yields a typed `Nanshon::SyscallRecord` and its `TraceSession`. Exporters can consume this pair directly. Text and JSON Lines are two consumers of the same observations.

| JSON fields | Meaning |
| --- | --- |
| `trace_id` | Random, nonzero, 16-byte ID encoded as 32 lowercase hex digits. Shared by all records from one attach. |
| `root_pid`, `root_start_ticks` | Process identity supplied at attach, present even after the root exits. |
| `pid`, `process_start_ticks` | Observed process identity. Start ticks use the same boot-time clock and units as procfs. `clock_ticks_per_second` gives the conversion rate. |
| `tid`, `thread_start_boottime_ns` | Calling thread at entry and its kernel start time in boot-time nanoseconds. |
| `parent_process` | Process ancestry at admission, represented by `{pid, start_ticks}`. For a seed, it is the parent seen in procfs. For a new process, it is the process that created it. Reparenting and `CLONE_PARENT` can make the current PPID differ. The root's parent is `null`. |
| `creator` | The task that created this task, represented by `{pid, tid, syscall_start_ns}`. The entire field is `null` when creation was unobserved. The start can be `null` when the task is known but its creating syscall had no captured entry. |
| `start_ns`, `duration_ns` | Kernel monotonic time at entry and elapsed nanoseconds, including time blocked and excluding system suspend. |
| `start_unix_ns`, `end_unix_ns` | Estimated Unix timestamps in nanoseconds. Their difference is exactly `duration_ns`. |

For example, a worker with PID 4100 and TID 4107 calls `clone` at monotonic time 9,001,000 ns. A syscall from the new child carries `"creator":{"pid":4100,"tid":4107,"syscall_start_ns":9001000}`. The creating record can be looked up by `(trace_id, pid, tid, start_ns)`. A `vfork` child can emit records before its creator returns. A name filter may omit the entry, and duration or error filters and ring drops can suppress the creator's eventual record. Consumers must accept both orders and missing references.

## Mapping to OpenTelemetry

A syscall provides a span name, a start, an end and typed attributes. A future OTLP exporter can reuse the session trace ID and assign each observation a nonzero 8-byte span ID. A process-level span could supply a shared parent if the exporter creates one. A link can express the observed relationship to the syscall that created a task even when the intervals do not nest. Resolve these links through the observation keys above and bound any cache used for late matches. Leave unresolved links absent. The trace ID describes one nanshon session. Correlation with an application's distributed trace would require its propagated context. [OpenTelemetry Trace API](https://opentelemetry.io/docs/specs/otel/trace/api/#spancontext) and [OTLP span fields](https://github.com/open-telemetry/opentelemetry-proto/blob/main/opentelemetry/proto/trace/v1/trace.proto).

`TraceSession` samples realtime between two host monotonic readings at attach and uses their midpoint to estimate a single clock offset. Convert the start once and add the kernel duration to get the end. Wall-clock adjustments or system suspend during a long session can shift the estimate. Keep the raw monotonic timestamps for duration and causal correlation. Process birth times use a boot-time clock that includes suspend and serve as identities.

## Live verification

`make test` runs the CLI on a native workload with an existing multithreaded tree, short-lived forks, `posix_spawn`, a non-leader exec, a worker that forks after its leader exits, and a grandchild that waits for root exit. Markers from the workload identify the actual PID and TID independently of the tracer. Separate tests filter out all records and stop the consumer while a descendant fills the ring.
