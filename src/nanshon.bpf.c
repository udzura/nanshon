#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include "numbers.h"

struct trace_event_raw_sys_enter {
    long id;
    unsigned long args[6];
} __attribute__((preserve_access_index));

struct trace_event_raw_sys_exit {
    long id;
    long ret;
} __attribute__((preserve_access_index));

const volatile __u32 target_tgid;
const volatile __u32 filter_names;
const volatile __u32 failed_only;
const volatile __u32 min_us;

struct syscall_record {
    __u64 start_ns;
    __u64 duration_ns;
    __u64 args[6];
    __s64 ret;
    __u32 tid;
    __u32 nr;
    __u32 captured;
    __u8 truncated;
    __u8 unreadable;
    __u8 noreturn;
    __u8 data[256];
};

/* Task identity survives a non-leader thread changing TID during exec. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);
    __type(key, __u64);
    __type(value, struct syscall_record);
} inflight SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);
    __type(value, __u64);
} selected SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 22);
} events SEC(".maps");

/* Admit new calls only while all three hooks are attached. */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} active SEC(".maps");

enum { RING_FULL, STATE_FULL, INCOMPLETE, LOSS_COUNT };

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, LOSS_COUNT);
    __type(key, __u32);
    __type(value, __u64);
} losses SEC(".maps");

static __always_inline void lost(__u32 cause)
{
    __u64 *count = bpf_map_lookup_elem(&losses, &cause);
    if (count)
        __sync_fetch_and_add(count, 1);
}

static __always_inline void capture(struct syscall_record *record, __u64 length)
{
    __u32 size = length > sizeof(record->data) ? sizeof(record->data) : length;
    if (size && bpf_probe_read_user(record->data, size, (void *)record->args[1])) {
        record->unreadable = 1;
        return;
    }
    record->captured = size;
    record->truncated = length > size;
}

SEC("tracepoint/raw_syscalls/sys_enter")
int enter_call(struct trace_event_raw_sys_enter *ctx)
{
    __u64 pid = bpf_get_current_pid_tgid();
    if ((pid >> 32) != target_tgid)
        return 0;

    __u32 zero = 0;
    __u64 *enabled = bpf_map_lookup_elem(&active, &zero);
    if (!enabled || !*enabled)
        return 0;

    __u64 start = bpf_ktime_get_ns();
    __u64 task = bpf_get_current_task();
    __u32 nr = ctx->id;
    /* A missing exit must not leave state for a later, filtered call. */
    if (bpf_map_lookup_elem(&inflight, &task)) {
        bpf_map_delete_elem(&inflight, &task);
        lost(INCOMPLETE);
    }
    if (filter_names && !bpf_map_lookup_elem(&selected, &nr))
        return 0;

    struct syscall_record record = {.start_ns = start, .tid = pid, .nr = nr};
#pragma unroll
    for (int i = 0; i < 6; i++)
        record.args[i] = ctx->args[i];
    if (nr == NR_OPENAT) {
        long size = bpf_probe_read_user_str(record.data, sizeof(record.data), (void *)record.args[1]);
        if (size <= 0) {
            record.unreadable = 1;
        } else {
            record.captured = size - 1;
            record.truncated = size == sizeof(record.data);
        }
    } else if (nr == NR_WRITE) {
        capture(&record, record.args[2]);
    }
    if (bpf_map_update_elem(&inflight, &task, &record, BPF_ANY))
        lost(STATE_FULL);
    return 0;
}

static __always_inline void emit(struct syscall_record *record, __u64 end, long ret)
{
    record->duration_ns = end - record->start_ns;
    if (record->duration_ns < (__u64)min_us * 1000)
        return;
    if (failed_only && (ret >= 0 || ret < -4095))
        return;
    record->ret = ret;
    if (record->nr == NR_READ && ret > 0)
        capture(record, ret);
    if (bpf_ringbuf_output(&events, record, sizeof(*record), 0))
        lost(RING_FULL);
}

SEC("tracepoint/raw_syscalls/sys_exit")
int leave_call(struct trace_event_raw_sys_exit *ctx)
{
    if ((bpf_get_current_pid_tgid() >> 32) != target_tgid)
        return 0;
    __u64 end = bpf_ktime_get_ns();
    __u64 task = bpf_get_current_task();
    struct syscall_record *record = bpf_map_lookup_elem(&inflight, &task);
    if (!record)
        return 0;
    if (record->nr == (__u32)ctx->id)
        emit(record, end, ctx->ret);
    else
        lost(INCOMPLETE);
    bpf_map_delete_elem(&inflight, &task);
    return 0;
}

SEC("tracepoint/sched/sched_process_exit")
int task_exit(void *ctx)
{
    if ((bpf_get_current_pid_tgid() >> 32) != target_tgid)
        return 0;
    __u64 task = bpf_get_current_task();
    struct syscall_record *record = bpf_map_lookup_elem(&inflight, &task);
    if (!record)
        return 0;
    if (record->nr == NR_EXIT || record->nr == NR_EXIT_GROUP) {
        record->noreturn = 1;
        emit(record, bpf_ktime_get_ns(), 0);
    } else {
        lost(INCOMPLETE);
    }
    bpf_map_delete_elem(&inflight, &task);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
