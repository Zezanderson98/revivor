#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define EPERM 1

char LICENSE[] SEC("license") = "GPL";

struct event {
    __u64 timestamp_ns;
    __u32 pid;
    __u32 tgid;
    __u32 kind;
    __u32 action;
    char comm[16];
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24);
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);
    __type(value, __u32);
} denied_pids SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);
    __type(value, __u32);
} isolated_tids SEC(".maps");

static __always_inline void emit_event(__u32 kind, __u32 action)
{
    struct event *event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event)
        return;

    event->timestamp_ns = bpf_ktime_get_ns();
    event->pid = bpf_get_current_pid_tgid();
    event->tgid = bpf_get_current_pid_tgid() >> 32;
    event->kind = kind;
    event->action = action;
    bpf_get_current_comm(&event->comm, sizeof(event->comm));
    bpf_ringbuf_submit(event, 0);
}

SEC("lsm/bprm_check_security")
int BPF_PROG(revivor_bprm_check, struct linux_binprm *bprm, int ret)
{
    if (ret) {
        emit_event(1, ret == -EPERM ? 1 : 0);
        return ret;
    }

    __u32 pid = bpf_get_current_pid_tgid();
    __u32 *denied = bpf_map_lookup_elem(&denied_pids, &pid);
    if (denied && *denied) {
        emit_event(1, 1);
        return -EPERM;
    }

    emit_event(1, 0);
    return 0;
}

SEC("lsm/socket_connect")
int BPF_PROG(revivor_socket_connect, struct socket *sock,
             struct sockaddr *address, int addrlen, int ret)
{
    if (ret) {
        emit_event(2, ret == -EPERM ? 1 : 0);
        return ret;
    }

    __u32 tgid = bpf_get_current_pid_tgid() >> 32;
    __u32 *isolated = bpf_map_lookup_elem(&isolated_tids, &tgid);
    if (isolated && *isolated) {
        emit_event(2, 1);
        return -EPERM;
    }
    emit_event(2, 0);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_execve")
int trace_execve(void *ctx)
{
    emit_event(1, 0);
    return 0;
}
