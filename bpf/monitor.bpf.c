#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define TASK_COMM_LEN 16
#define PATH_MAX 256
#define TARGET_PATH "/etc/passwd"
#define TARGET_PATH_LEN 11

#define O_WRONLY 00000001
#define O_RDWR   00000002
#define O_ACCMODE 00000003

char LICENSE[] SEC("license") = "Dual BSD/GPL";

struct event {
    __u32 pid;
    __u32 tgid;
    __u32 uid;
    __u32 gid;
    char comm[TASK_COMM_LEN];
    __u64 timestamp;
    __u8 type;
    __u8 is_alert;
    union {
        struct {
            char filename[PATH_MAX];
            __u32 flags;
        } open;
        struct {
            __u32 addr;
            __u16 port;
        } connect;
        struct {
            char filename[PATH_MAX];
            char alert_type[32];
        } alert;
    } data;
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

struct tracepoint_sys_enter_args {
    unsigned long long unused;
    long syscall_nr;
    unsigned long args[6];
};

static __always_inline int str_starts_with(const char *str, const char *prefix, int prefix_len)
{
    for (int i = 0; i < prefix_len; i++) {
        if (str[i] != prefix[i])
            return 0;
    }
    return 1;
}

SEC("tracepoint/syscalls/sys_enter_openat")
int tracepoint_sys_enter_openat(struct tracepoint_sys_enter_args *ctx)
{
    struct event *e;
    const char *filename;
    __u32 flags;
    __u32 uid;
    char fname[PATH_MAX];
    long ret;
    int is_write = 0;
    int is_sensitive = 0;

    filename = (const char *)ctx->args[1];
    flags = (__u32)ctx->args[2];
    uid = bpf_get_current_uid_gid();

    ret = bpf_probe_read_user_str(fname, sizeof(fname), filename);
    if (ret < 0)
        return 0;

    is_write = (flags & O_ACCMODE) == O_WRONLY || (flags & O_ACCMODE) == O_RDWR;

    if (ret >= TARGET_PATH_LEN && str_starts_with(fname, TARGET_PATH, TARGET_PATH_LEN)) {
        is_sensitive = 1;
    }

    e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return 0;

    e->pid = bpf_get_current_pid_tgid();
    e->tgid = bpf_get_current_pid_tgid() >> 32;
    e->uid = uid;
    e->gid = bpf_get_current_uid_gid() >> 32;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    e->timestamp = bpf_ktime_get_ns();

    if (is_sensitive && is_write && uid != 0) {
        e->type = 2;
        e->is_alert = 1;
        __builtin_memcpy(&e->data.alert.filename, fname, sizeof(e->data.alert.filename));
        const char alert_msg[] = "SUSPICIOUS_ETC_PASSWD_WRITE";
        __builtin_memcpy(&e->data.alert.alert_type, alert_msg, sizeof(alert_msg));
    } else {
        e->type = 0;
        e->is_alert = 0;
        __builtin_memcpy(&e->data.open.filename, fname, sizeof(e->data.open.filename));
        e->data.open.flags = flags;
    }

    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_connect")
int tracepoint_sys_enter_connect(struct tracepoint_sys_enter_args *ctx)
{
    struct event *e;
    struct sockaddr_in addr;
    long ret;

    e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return 0;

    e->pid = bpf_get_current_pid_tgid();
    e->tgid = bpf_get_current_pid_tgid() >> 32;
    e->uid = bpf_get_current_uid_gid();
    e->gid = bpf_get_current_uid_gid() >> 32;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    e->timestamp = bpf_ktime_get_ns();
    e->type = 1;
    e->is_alert = 0;

    ret = bpf_probe_read_user(&addr, sizeof(addr), (void *)ctx->args[1]);
    if (ret == 0 && addr.sin_family == 2) {
        e->data.connect.addr = addr.sin_addr.s_addr;
        e->data.connect.port = bpf_ntohs(addr.sin_port);
    } else {
        e->data.connect.addr = 0;
        e->data.connect.port = 0;
    }

    bpf_ringbuf_submit(e, 0);
    return 0;
}
