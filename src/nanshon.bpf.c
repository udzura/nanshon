#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include "numbers.h"

struct trace_event_raw_sys_enter {
    long id;
    unsigned long args[6];
} __attribute__((preserve_access_index));

struct trace_event_raw_sys_exit {
    long id;
    long ret;
} __attribute__((preserve_access_index));

struct signal_struct {
    struct { int counter; } live;
} __attribute__((preserve_access_index));

/* Basename of the executable backing the current address space. */
struct qstr {
    const unsigned char *name;
} __attribute__((preserve_access_index));

struct dentry {
    struct qstr d_name;
} __attribute__((preserve_access_index));

struct path {
    struct dentry *dentry;
} __attribute__((preserve_access_index));

struct file {
    struct path f_path;
} __attribute__((preserve_access_index));

struct mm_struct {
    struct file *exe_file;
} __attribute__((preserve_access_index));

struct task_struct {
    struct mm_struct *mm;
    struct signal_struct *signal;
    struct task_struct *group_leader;
    int tgid;
    __u64 start_boottime;
} __attribute__((preserve_access_index));

const volatile __u32 target_tgid;
const volatile __u32 follow_forks;
const volatile __u32 collector_tgid;
const volatile __u32 filter_names;
const volatile __u32 include_task_names;
const volatile __u32 failed_only;
const volatile __u32 min_us;

/* A bootstrap identity matches /proc/PID/stat; origin is fixed on admission. */
struct task_origin {
    __u64 start_ticks;
    __u64 parent_start_ticks;
    __u64 creator_call_start_ns;
    __u32 parent_pid;
    __u32 creator_pid;
    __u32 creator_tid;
};

struct syscall_record {
    __u64 start_ns;
    __u64 duration_ns;
    __u64 args[6];
    __u64 process_start_ticks;
    __u64 parent_start_ticks;
    __u64 thread_start_boottime_ns;
    __u64 creator_call_start_ns;
    __s64 ret;
    __u32 pid;
    __u32 tid;
    __u32 parent_pid;
    __u32 creator_pid;
    __u32 creator_tid;
    __u32 nr;
    __u32 captured;
    __u8 truncated;
    __u8 unreadable;
    __u8 noreturn;
    __u8 data[256];
    char program_name[32];
    char thread_name[16];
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

/* Userspace holds a pidfd for each initial process group. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);
    __type(key, __u32);
    __type(value, struct task_origin);
} seeds SEC(".maps");

/* Forked tasks are registered before wakeup and removed at sched_process_exit. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 32768);
    __type(key, __u64);
    __type(value, struct task_origin);
} members SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} live_tasks SEC(".maps");

/* During bootstrap propagate forks while userspace discovers existing groups. */
enum trace_mode { STOPPED, CAPTURING, DISCOVERING };
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} active SEC(".maps");

enum { RING_FULL, STATE_FULL, INCOMPLETE, TREE_FULL, LOSS_COUNT };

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

static __always_inline __u64 trace_mode(void)
{
    __u32 zero = 0;
    __u64 *enabled = bpf_map_lookup_elem(&active, &zero);
    return enabled ? *enabled : STOPPED;
}

static __always_inline struct task_origin *origin_for(__u64 task, __u32 pid)
{
    if (follow_forks) {
        struct task_origin *member = bpf_map_lookup_elem(&members, &task);
        if (member)
            return member;
    } else if (pid != target_tgid) {
        return 0;
    }

    struct task_origin *seed = bpf_map_lookup_elem(&seeds, &pid);
    if (!seed)
        return 0;
    __u64 birth = BPF_CORE_READ((struct task_struct *)task, group_leader, start_boottime);
    return birth / NS_PER_CLOCK_TICK == seed->start_ticks ? seed : 0;
}

SEC("raw_tp/sched_process_fork")
int follow_child(struct bpf_raw_tracepoint_args *ctx)
{
    if (!follow_forks)
        return 0;
    __u64 pid_tid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tid >> 32;
    __u64 parent_key = ctx->args[0];
    struct task_origin *parent = origin_for(parent_key, pid);
    if (!parent || trace_mode() == STOPPED)
        return 0;

    __u64 child_key = ctx->args[1];
    struct task_struct *child = (struct task_struct *)child_key;
    __u32 child_pid = BPF_CORE_READ(child, tgid);
    if (child_pid == collector_tgid)
        return 0;

    struct task_origin origin = *parent;
    if (child_pid != pid) {
        origin.start_ticks = BPF_CORE_READ(child, start_boottime) / NS_PER_CLOCK_TICK;
        origin.parent_start_ticks = parent->start_ticks;
        origin.parent_pid = pid;
    }
    /* This link survives vfork/exec and delivery of the child before the
     * creator's syscall returns. Record it even if that return is filtered. */
    struct syscall_record *creator = bpf_map_lookup_elem(&inflight, &parent_key);
    origin.creator_call_start_ns = creator ? creator->start_ns : 0;
    origin.creator_pid = pid;
    origin.creator_tid = (__u32)pid_tid;

    __u32 zero = 0;
    __u64 *live = bpf_map_lookup_elem(&live_tasks, &zero);
    if (live && !bpf_map_update_elem(&members, &child_key, &origin, BPF_NOEXIST))
        __sync_fetch_and_add(live, 1);
    else
        lost(TREE_FULL);
    return 0;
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
    __u64 pid_tid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tid >> 32;
    __u64 task = bpf_get_current_task();
    struct task_origin *origin = origin_for(task, pid);
    if (!origin || trace_mode() != CAPTURING)
        return 0;

    __u64 start = bpf_ktime_get_ns();
    __u32 nr = ctx->id;
    /* A missing exit must not leave state for a later, filtered call. */
    if (bpf_map_lookup_elem(&inflight, &task)) {
        bpf_map_delete_elem(&inflight, &task);
        lost(INCOMPLETE);
    }
    if (filter_names && !bpf_map_lookup_elem(&selected, &nr))
        return 0;

    struct syscall_record record = {
        .start_ns = start, .pid = pid, .tid = (__u32)pid_tid, .nr = nr,
        .process_start_ticks = origin->start_ticks,
        .parent_pid = origin->parent_pid, .parent_start_ticks = origin->parent_start_ticks,
        .creator_pid = origin->creator_pid, .creator_tid = origin->creator_tid,
        .creator_call_start_ns = origin->creator_call_start_ns,
        .thread_start_boottime_ns = BPF_CORE_READ((struct task_struct *)task, start_boottime),
    };
    if (include_task_names) {
        const unsigned char *name = BPF_CORE_READ((struct task_struct *)task, mm, exe_file,
                                                  f_path.dentry, d_name.name);
        if (name && bpf_probe_read_kernel_str(record.program_name, sizeof(record.program_name), name) < 0)
            record.program_name[0] = '\0';
        bpf_get_current_comm(record.thread_name, sizeof(record.thread_name));
    }
    /* Reading the whole field avoids direct loads from a shifted tracepoint
     * context pointer, which some kernel verifiers reject. */
    if (BPF_CORE_READ_INTO(&record.args, ctx, args)) {
        lost(INCOMPLETE);
        return 0;
    }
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
    if (!follow_forks && (bpf_get_current_pid_tgid() >> 32) != target_tgid)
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
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    if (!follow_forks && pid != target_tgid)
        return 0;
    __u64 task = bpf_get_current_task();
    struct syscall_record *record = bpf_map_lookup_elem(&inflight, &task);
    if (record) {
        if (record->nr == NR_EXIT || record->nr == NR_EXIT_GROUP) {
            record->noreturn = 1;
            emit(record, bpf_ktime_get_ns(), 0);
        } else {
            lost(INCOMPLETE);
        }
        bpf_map_delete_elem(&inflight, &task);
    }
    /* Retire bootstrap identities before the TGID can be recycled, even
     * while userspace is stalled. Other exiting threads can still emit
     * their own inflight records. signal->live was decremented in do_exit. */
    if (bpf_map_lookup_elem(&seeds, &pid)) {
        int live_threads;
        if (!BPF_CORE_READ_INTO(&live_threads, (struct task_struct *)task, signal, live.counter) &&
            !live_threads)
            bpf_map_delete_elem(&seeds, &pid);
    }
    /* Publish the final record before the last descendant can disappear. */
    if (follow_forks && !bpf_map_delete_elem(&members, &task)) {
        __u32 zero = 0;
        __u64 *live = bpf_map_lookup_elem(&live_tasks, &zero);
        if (live)
            __sync_fetch_and_sub(live, 1);
    }
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
