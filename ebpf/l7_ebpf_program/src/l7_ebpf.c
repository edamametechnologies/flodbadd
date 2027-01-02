/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/* 
 * L7 eBPF Program for Network Session Tracking
 * 
 * This program hooks into kernel network events to track socket
 * connections and associate them with the processes that created them.
 * 
 * It attaches to tcp_set_state, tcp_v4_connect, and tcp_v6_connect kprobes
 * to capture TCP connection state changes and associate them with processes.
 * 
 * Supports both IPv4 and IPv6.
 */

/* Include our minimal vmlinux.h first for kernel structure definitions */
#include "vmlinux.h"

/* Include BPF helper headers */
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

/* 
 * Note: We intentionally do NOT include <bpf/bpf_tracing.h> because it 
 * redefines PT_REGS_PARM* macros using short register names (di, si) that
 * conflict with our vmlinux.h struct pt_regs which uses full names (rdi, rsi).
 * Our vmlinux.h already provides the necessary PT_REGS_PARM* definitions.
 */

#define MAX_ENTRIES 65536

/* Network protocol constants */
#define IPPROTO_TCP 6
#define IPPROTO_UDP 17

/* Socket states */
#define TCP_ESTABLISHED 1
#define TCP_SYN_SENT 2
#define TCP_SYN_RECV 3
#define TCP_CLOSE 7

/*
 * sock_common structure offsets (verified with pahole on 6.8.0-88-generic)
 * These are used for direct memory reads without CO-RE.
 * 
 * struct sock_common {
 *     union {
 *         struct { __be32 skc_daddr; __be32 skc_rcv_saddr; };  // 0, 4
 *     };
 *     union { unsigned int skc_hash; };                        // 8
 *     union {
 *         struct { __be16 skc_dport; __u16 skc_num; };         // 12, 14
 *     };
 *     unsigned short skc_family;                               // 16
 *     volatile unsigned char skc_state;                        // 18
 *     ...
 *     struct in6_addr skc_v6_daddr;                            // 56 (16 bytes)
 *     struct in6_addr skc_v6_rcv_saddr;                        // 72 (16 bytes)
 * };
 */
#define SKC_DADDR_OFFSET        0
#define SKC_RCV_SADDR_OFFSET    4
#define SKC_DPORT_OFFSET        12
#define SKC_NUM_OFFSET          14
#define SKC_FAMILY_OFFSET       16
#define SKC_V6_DADDR_OFFSET     56
#define SKC_V6_RCV_SADDR_OFFSET 72

/* Data structures matching the Rust side */
struct session_key {
    __u32 src_ip[4];    /* IPv4/IPv6 address (IPv4 uses first element) */
    __u32 dst_ip[4];    /* IPv4/IPv6 address (IPv4 uses first element) */
    __u16 src_port;
    __u16 dst_port;
    __u8 protocol;      /* TCP=6, UDP=17 */
    __u8 family;        /* AF_INET=2, AF_INET6=10 */
    __u16 padding;      /* Ensure alignment */
};

struct process_info {
    __u32 pid;
    __u32 uid;
    __u64 start_time;
    char process_name[16];
    /* The comm (16 bytes) stands in for the path: no image path is resolved
     * in the kernel. */
    char process_path[128];
    char username[32];
    /* The process the row names, by its start, and its parent at that
     * moment (`read_process_start`; 0 where the read failed): a reader that
     * looks the pids up in /proc later checks that they still are the same
     * processes. Without the kernel's types, each by a moment it held its
     * pid (`current_process_time`, `current_parent`). */
    __u64 process_start_ns;
    __u64 parent_start_ns;
    __u32 parent_pid;
    __u32 pad;
};

/* eBPF maps */

/* Established TCP connections -> the process that owns them. An entry lives
 * from TCP_ESTABLISHED to TCP_CLOSE (tcp_set_state below), so the map holds
 * the host's live connections only. Before 2026-09-29 nothing ever deleted
 * from it: a plain HASH map refuses new keys once full, so after 65,536
 * connections in the process lifetime Linux L7 attribution silently stopped
 * for every new connection. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_ENTRIES);
    __type(key, struct session_key);
    __type(value, struct process_info);
} l7_connections SEC(".maps");

/* Connections that have closed, moved here at TCP_CLOSE so a lookup that
 * comes after the close (a short-lived connection resolved on the capture's
 * next pass) still finds its process. LRU: the oldest closed entries make
 * room, so this map never refuses an insert. */
#define CLOSED_MAX_ENTRIES 16384
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, CLOSED_MAX_ENTRIES);
    __type(key, struct session_key);
    __type(value, struct process_info);
} l7_closed_connections SEC(".maps");

/* Helper map to track socket to process mappings: the connecting process,
 * captured in its own context at tcp_v{4,6}_connect, keyed by the socket
 * pointer until the socket closes, or until the connect call fails before
 * the handshake (the return probes below). */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_ENTRIES);
    __type(key, __u64);  /* socket pointer */
    __type(value, struct process_info);
} socket_to_process SEC(".maps");

/* The socket of a connect call in progress, per thread, for its return
 * probe: a call that fails (a route error, an address in use) never reaches
 * TCP_CLOSE through tcp_set_state, so its socket_to_process entry is
 * dropped there. LRU: a return probe that did not attach leaves nothing
 * that grows without bound. */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 16384);
    __type(key, __u64);  /* pid_tgid */
    __type(value, __u64); /* socket pointer */
} connect_in_progress SEC(".maps");

/*
 * Process-event monitoring stream (monitoring role only). A ringbuf of
 * exec/fork/exit events plus a child->parent map so exec/exit events
 * carry ppid without userspace /proc races. Requires
 * kernel 5.8+ for BPF_MAP_TYPE_RINGBUF; on older kernels the loader's
 * tracepoint attach fails and the stream degrades to absent (fail-open).
 */
#ifndef BPF_MAP_TYPE_RINGBUF
#define BPF_MAP_TYPE_RINGBUF 27
#endif

#define PROC_EVENT_EXEC 1
#define PROC_EVENT_FORK 2
#define PROC_EVENT_EXIT 3
/* Cross-process memory / task access attempt (ptrace_may_access): pid =
 * requester tgid, ppid slot = target tgid (0: not known), uid slot = ptrace
 * mode bits, filename = target comm. Self-access is filtered in-kernel. */
#define PROC_EVENT_TASK_ACCESS 4

struct proc_event {
    __u32 kind;
    __u32 pid;
    __u32 ppid;
    __u32 uid;
    char filename[256]; /* exec: binary path; fork/exit: comm */
    /* The kernel's identity of the process image (`mm->exe_file`'s inode
     * number, its generation and its superblock's device), read at the
     * event: for an exec, the image the exec loaded; for a task access, the
     * requester's image at the access. Two events name the same file
     * exactly when their identities are equal, whatever path each was
     * reached by. The generation tells apart two inodes with one number on
     * one device (btrfs subvolumes share their superblock's device and
     * number their inodes each from its own counter). image_valid is 0
     * where it was not read (other kinds, or the read failed). */
    __u64 image_ino;
    __u32 image_dev;
    __u32 image_gen;
    __u32 image_valid;
    /* Task access: the requester's uid (the uid slot holds the mode). */
    __u32 requester_uid;
    /* When the process `pid` started, on the boot clock (what
     * /proc/<pid>/stat shows in ticks): with the pid, it says which process
     * the event is of, so that one read from /proc afterwards is not taken
     * for it when it took the pid since. An exec, an exit and a task access
     * carry the start itself; a fork its own time, microseconds after the
     * child's start; a connect its own time, which the process started
     * before. Without the kernel's types (`kernel_types`) an exec, an exit
     * and a task access carry a moment at which it held the pid
     * (`current_process_time`). 0: not read. */
    __u64 start_ns;
    /* The same of the process in the ppid slot: the parent of a fork, an
     * exec or an exit, the target of a task access. Without the kernel's
     * types: a moment it held that pid. */
    __u64 ppid_start_ns;
    /* Task access: the requester's parent. */
    __u32 requester_ppid;
    __u32 pad;
};

/* Whether the offsets of the kernel structures read below are the running
 * kernel's: the loader sets it, before the load, when it relocates the object
 * against the kernel's BTF. Without (0) those offsets are the flavours' own,
 * of no kernel, and nothing is read through them: every reader below answers
 * "not read", and what a record says of its processes comes from the helpers
 * and from what the programs saw themselves. */
const volatile __u32 kernel_types = 0;

/* The trimmed vmlinux.h carries none of these types; declare only the
 * fields read, as CO-RE flavours (the `___local` suffix is stripped when the
 * loader relocates against the running kernel's BTF). */
struct super_block___local {
    unsigned int s_dev;
} __attribute__((preserve_access_index));

struct inode___local {
    unsigned long i_ino;
    __u32 i_generation;
    struct super_block___local *i_sb;
} __attribute__((preserve_access_index));

/* One image identity, as both readers take it. */
struct image_id {
    __u64 ino;
    __u32 dev;
    __u32 gen;
};

struct file___local {
    struct inode___local *f_inode;
} __attribute__((preserve_access_index));

struct mm_struct___local {
    struct file___local *exe_file;
} __attribute__((preserve_access_index));

/* The identity of the image `mm` runs. 0 when a pointer on the way is
 * null or a read fails (a kernel thread has no mm). */
static __always_inline int read_mm_image(struct mm_struct___local *mm, struct image_id *id)
{
    if (!mm)
        return 0;
    struct file___local *exe = 0;
    if (bpf_core_read(&exe, sizeof(exe), &mm->exe_file) || !exe)
        return 0;
    struct inode___local *inode = 0;
    if (bpf_core_read(&inode, sizeof(inode), &exe->f_inode) || !inode)
        return 0;
    unsigned long i_ino = 0;
    if (bpf_core_read(&i_ino, sizeof(i_ino), &inode->i_ino))
        return 0;
    __u32 i_generation = 0;
    if (bpf_core_read(&i_generation, sizeof(i_generation), &inode->i_generation))
        return 0;
    struct super_block___local *sb = 0;
    if (bpf_core_read(&sb, sizeof(sb), &inode->i_sb) || !sb)
        return 0;
    unsigned int s_dev = 0;
    if (bpf_core_read(&s_dev, sizeof(s_dev), &sb->s_dev))
        return 0;
    id->ino = (__u64)i_ino;
    id->dev = (__u32)s_dev;
    id->gen = i_generation;
    return 1;
}

static __always_inline void clear_image(struct proc_event *ev)
{
    ev->image_ino = 0;
    ev->image_dev = 0;
    ev->image_gen = 0;
    ev->image_valid = 0;
}

/* The trimmed vmlinux.h carries no task_struct either; the same applies, so
 * the offsets of its fields are resolved per kernel rather than assumed. */
struct task_struct___local {
    int tgid;
    char comm[16];
    struct mm_struct___local *mm;
    struct task_struct___local *real_parent;
    struct task_struct___local *group_leader;
    __u64 start_boottime;
} __attribute__((preserve_access_index));

/* When the process `task` belongs to started: its main thread's start on the
 * boot clock, in nanoseconds. /proc/<pid>/stat shows the same value in clock
 * ticks, so userspace can tell whether a pid it reads later is still this
 * process. An exec keeps it. 0 when it cannot be read. */
static __always_inline __u64 read_process_start(struct task_struct___local *task)
{
    if (!kernel_types || !task)
        return 0;
    struct task_struct___local *leader = 0;
    if (bpf_core_read(&leader, sizeof(leader), &task->group_leader) || !leader)
        return 0;
    __u64 start = 0;
    if (bpf_core_read(&start, sizeof(start), &leader->start_boottime))
        return 0;
    return start;
}

/* A process, by its pid and its start, or without the kernel's types by a
 * moment it held that pid. */
struct process_ref {
    __u64 start_ns;
    __u32 pid;
    __u32 pad;
};

/* The parent of the process `task` belongs to, now. Its pid is 0 when it
 * cannot be read, or for a process without one. */
static __always_inline void read_parent(struct task_struct___local *task, struct process_ref *parent)
{
    parent->start_ns = 0;
    parent->pid = 0;
    parent->pad = 0;
    if (!kernel_types || !task)
        return;
    struct task_struct___local *up = 0;
    if (bpf_core_read(&up, sizeof(up), &task->real_parent) || !up)
        return;
    int tgid = 0;
    if (bpf_core_read(&tgid, sizeof(tgid), &up->tgid))
        return;
    parent->pid = (__u32)tgid;
    parent->start_ns = read_process_start(up);
}

/* The identity of the image `task` runs. */
static __always_inline int read_task_image(struct task_struct___local *task, struct image_id *id)
{
    if (!kernel_types || !task)
        return 0;
    struct mm_struct___local *mm = 0;
    if (bpf_core_read(&mm, sizeof(mm), &task->mm))
        return 0;
    return read_mm_image(mm, id);
}

static __always_inline void fill_current_image(struct proc_event *ev)
{
    struct image_id id = {};
    struct task_struct___local *me = (struct task_struct___local *)bpf_get_current_task();
    if (read_task_image(me, &id)) {
        ev->image_ino = id.ino;
        ev->image_dev = id.dev;
        ev->image_gen = id.gen;
        ev->image_valid = 1;
    } else {
        clear_image(ev);
    }
}


struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 262144);
} proc_events SEC(".maps");

struct fork_record {
    struct process_ref parent; /* the process that forked it */
    __u64 forked_ns;           /* when, on the boot clock */
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_ENTRIES);
    __type(key, __u32);   /* child pid */
    __type(value, struct fork_record);
} proc_parent SEC(".maps");

/* Without the kernel's types a task's pid cannot be read from the task, and
 * the target of an access is given as a task. The processes that are known by
 * the address of their main thread: each at its exec and at its forks, the
 * ones already running when the sensor looks them up (`view_pid`), until they
 * end. Left empty, and one entry large, when the types are known. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 32768);
    __type(key, __u64);   /* the main thread's task */
    __type(value, struct process_ref);
} process_of_task SEC(".maps");

/* When the current process started; without the kernel's types the first
 * moment known at which it held its pid: its fork, or now for one forked
 * before the programs attached. */
static __always_inline __u64 current_process_time(void)
{
    if (kernel_types)
        return read_process_start((struct task_struct___local *)bpf_get_current_task());
    __u32 pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    struct fork_record *fork = bpf_map_lookup_elem(&proc_parent, &pid);
    return fork ? fork->forked_ns : bpf_ktime_get_boot_ns();
}

/* The parent of the current process; without the kernel's types the process
 * that forked it, and none for one forked before the programs attached. */
static __always_inline void current_parent(struct process_ref *parent)
{
    if (kernel_types) {
        read_parent((struct task_struct___local *)bpf_get_current_task(), parent);
        return;
    }
    __u32 pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    struct fork_record *fork = bpf_map_lookup_elem(&proc_parent, &pid);
    if (fork)
        *parent = fork->parent;
}

/* `task` is the main thread of the process that held `pid` at `held_ns`. */
static __always_inline void note_process_task(__u64 task, __u32 pid, __u64 held_ns)
{
    struct process_ref process = {};
    process.pid = pid;
    process.start_ns = held_ns;
    bpf_map_update_elem(&process_of_task, &task, &process, BPF_ANY);
}

static __always_inline void note_current_task(void)
{
    __u64 id = bpf_get_current_pid_tgid();
    if (kernel_types || (__u32)id != (__u32)(id >> 32))
        return;
    note_process_task(bpf_get_current_task(), (__u32)id, current_process_time());
}

/*
 * sched_process_exec context layout (from
 * /sys/kernel/tracing/events/sched/sched_process_exec/format): the 8-byte
 * common header is type(2)+flags(1)+preempt(1)+pid(4), then
 * __data_loc filename @8, pid @12, old_pid @16. Unchanged across every
 * kernel we run on, so it can be a fixed struct.
 */
struct tp_sched_process_exec {
    __u64 _common;
    __u32 __data_loc_filename;
    __u32 pid;
    __u32 old_pid;
};

/*
 * sched_process_fork / sched_process_exit are NOT layout-stable: 6.17
 * stores the comm fields of sched_process_fork as __data_loc (record is
 * 24 bytes) while 5.x/6.8 keep inline char[16] (record is 48 bytes).
 * Direct ctx loads at the wrong offset are rejected at ATTACH time
 * (perf_event_set_bpf_prog: max_ctx_offset > record size -> EACCES),
 * which is exactly the "bpf_link_create failed" seen on a 6.17
 * kernel. So the loader reads the live `format` files and hands
 * the offsets in through `proc_tp_cfg`; the programs then read every
 * field with bpf_probe_read_kernel (no direct ctx access, so nothing
 * for max_ctx_offset to trip on) and stay silent (fail-open) until the
 * config is valid.
 */
struct proc_tp_cfg {
    __u32 valid;
    __u32 fork_parent_pid_off;
    __u32 fork_child_pid_off;
    __u32 fork_child_comm_off;
    __u32 fork_child_comm_data_loc; /* 1: __data_loc u32 at off; 0: inline char[16] */
    __u32 exit_pid_off;
    __u32 exit_comm_off;
    __u32 exit_comm_data_loc;
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct proc_tp_cfg);
} proc_tp_cfg SEC(".maps");

static __always_inline __u32 tp_read_u32(void *ctx, __u32 off)
{
    __u32 v = 0;
    bpf_probe_read_kernel(&v, sizeof(v), (void *)ctx + off);
    return v;
}

/* Copy a 16-byte comm that is either inline at `off` or behind a
 * __data_loc descriptor stored at `off`. */
static __always_inline void tp_read_comm(void *ctx, __u32 off, __u32 data_loc,
                                         char *dst, __u32 dst_len)
{
    if (data_loc) {
        __u32 loc = tp_read_u32(ctx, off);
        off = loc & 0xFFFF;
    }
    bpf_probe_read_kernel_str(dst, dst_len, (void *)ctx + off);
}

/*
 * Helper to extract IPv4 address from sock_common
 * Uses stable offsets for skc_rcv_saddr (src) and skc_daddr (dst)
 */
static __always_inline __u32 extract_ipv4_addr(struct sock *sk, int is_src) {
    __u32 addr = 0;
    int offset = is_src ? SKC_RCV_SADDR_OFFSET : SKC_DADDR_OFFSET;
    bpf_probe_read_kernel(&addr, sizeof(addr), (void *)sk + offset);
    return addr;
}

/*
 * Helper to extract IPv6 address from sock_common
 * Uses skc_v6_rcv_saddr (src) at offset 72 and skc_v6_daddr (dst) at offset 56
 */
static __always_inline void extract_ipv6_addr(struct sock *sk, int is_src, __u32 *addr) {
    int offset = is_src ? SKC_V6_RCV_SADDR_OFFSET : SKC_V6_DADDR_OFFSET;
    
    /* Read all 16 bytes (4 x __u32) of the IPv6 address */
    bpf_probe_read_kernel(addr, 16, (void *)sk + offset);
}

/*
 * Helper to extract port numbers from sock_common
 * skc_dport is in network byte order, skc_num is in host byte order
 */
static __always_inline __u16 extract_port(struct sock *sk, int is_src) {
    __u16 port = 0;
    if (is_src) {
        bpf_probe_read_kernel(&port, sizeof(port), (void *)sk + SKC_NUM_OFFSET);
    } else {
        bpf_probe_read_kernel(&port, sizeof(port), (void *)sk + SKC_DPORT_OFFSET);
        port = bpf_ntohs(port);
    }
    return port;
}

/*
 * Helper to get username from UID
 * Formats as "root" for UID 0, otherwise "uid-{number}"
 */
static __always_inline void get_username_from_uid(__u32 uid, char *username, int username_size) {
    if (uid == 0) {
        __builtin_memcpy(username, "root", 5);
        return;
    }
    
    /* Format as "uid-{number}" */
    char prefix[] = "uid-";
    int i = 0;
    
    /* Copy prefix */
    #pragma unroll
    for (i = 0; i < 4; i++) {
        username[i] = prefix[i];
    }
    
    /* Convert number to string (simplified, up to 10 digits) */
    char digits[12];
    int digit_count = 0;
    __u32 temp_uid = uid;
    
    while (temp_uid > 0 && digit_count < 10) {
        digits[digit_count++] = '0' + (temp_uid % 10);
        temp_uid /= 10;
    }
    
    /* Reverse and append digits */
    for (int j = digit_count - 1; j >= 0 && i < username_size - 1; j--, i++) {
        username[i] = digits[j];
    }
    
    username[i] = '\0';
}

/* Helper to validate IP addresses */
static __always_inline int is_valid_ip(struct session_key *key) {
    if (key->family == AF_INET) {
        return key->src_ip[0] != 0 || key->dst_ip[0] != 0;
    } else if (key->family == AF_INET6) {
        return key->src_ip[0] != 0 || key->src_ip[1] != 0 || 
               key->src_ip[2] != 0 || key->src_ip[3] != 0 ||
               key->dst_ip[0] != 0 || key->dst_ip[1] != 0 ||
               key->dst_ip[2] != 0 || key->dst_ip[3] != 0;
    }
    return 0;
}

/* Helper to check if we should track this connection */
static __always_inline int should_track_connection(struct session_key *key) {
    /* Don't track if no valid IPs */
    if (!is_valid_ip(key)) {
        return 0;
    }
    
    /* Don't track if both ports are zero */
    if (key->src_port == 0 && key->dst_port == 0) {
        return 0;
    }
    
    /* Track all TCP connections */
    if (key->protocol == IPPROTO_TCP) {
        return 1;
    }
    
    /* For UDP, track DNS (53) and other well-known services */
    if (key->protocol == IPPROTO_UDP) {
        return key->src_port == 53 || key->dst_port == 53 ||
               key->src_port < 1024 || key->dst_port < 1024;
    }
    
    return 0;
}

/* Extract process information for the current task */
static __always_inline void get_process_info(struct process_info *info) {
    /* Get PID and UID */
    info->pid = bpf_get_current_pid_tgid() >> 32;
    info->uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    
    /* Get process name */
    bpf_get_current_comm(info->process_name, sizeof(info->process_name));
    
    /* `start_time` is 0 here: a connect probe sets it to the time of the
     * connect call (bpf_ktime_get_ns, CLOCK_MONOTONIC), so a row filed from
     * any other context (the task that ran the handshake) carries 0, and
     * userspace never reads it as the connector. */
    info->start_time = 0;
    
    /* Process path - use comm as placeholder, userspace resolves via /proc/<pid>/exe */
    bpf_get_current_comm(info->process_path, 16);
    
    /* Username from UID */
    get_username_from_uid(info->uid, info->username, sizeof(info->username));

    struct process_ref parent = {};
    current_parent(&parent);
    info->process_start_ns = current_process_time();
    info->parent_start_ns = parent.start_ns;
    info->parent_pid = parent.pid;
    info->pad = 0;
}

/*
 * Kprobe handler for tcp_set_state
 * Called when a TCP socket changes state. ESTABLISHED records the connection
 * and its process; CLOSE retires it (every TCP socket that was established
 * reaches TCP_CLOSE through here, including via TIME_WAIT: tcp_time_wait ->
 * tcp_done). The kprobe runs at function entry, before the kernel unhashes
 * the socket, so the addresses and ports still describe the connection.
 * Works for both IPv4 and IPv6 connections
 */
SEC("kprobe/tcp_set_state")
int minimal_probe(struct pt_regs *ctx) {
    struct sock *sk = (struct sock *)PT_REGS_PARM1(ctx);
    int new_state = (int)PT_REGS_PARM2(ctx);

    if (!sk) return 0;

    /* Only ESTABLISHED (record) and CLOSE (retire) matter */
    if (new_state != TCP_ESTABLISHED && new_state != TCP_CLOSE) {
        return 0;
    }

    __u64 sock_ptr = (__u64)sk;
    if (new_state == TCP_CLOSE) {
        /* The connect-time identity was only needed until ESTABLISHED; a
         * connect that never got there (refused, timed out) closes too.
         * Keyed by the socket pointer, so drop it before any address check. */
        bpf_map_delete_elem(&socket_to_process, &sock_ptr);
    }

    /* Read socket family */
    __u16 family = 0;
    bpf_probe_read_kernel(&family, sizeof(family), (void *)sk + SKC_FAMILY_OFFSET);
    
    /* Only track IPv4 and IPv6 */
    if (family != AF_INET && family != AF_INET6) {
        return 0;
    }
    
    /* Build session key */
    struct session_key key = {0};
    key.family = family;
    key.protocol = IPPROTO_TCP;
    
    if (family == AF_INET) {
        key.src_ip[0] = extract_ipv4_addr(sk, 1);
        key.dst_ip[0] = extract_ipv4_addr(sk, 0);
    } else {
        /* IPv6: read full 128-bit addresses */
        extract_ipv6_addr(sk, 1, key.src_ip);
        extract_ipv6_addr(sk, 0, key.dst_ip);
    }
    
    key.src_port = extract_port(sk, 1);
    key.dst_port = extract_port(sk, 0);
    
    /* Validate and check if we should track */
    if (!should_track_connection(&key)) {
        return 0;
    }

    if (new_state == TCP_CLOSE) {
        /* Retire the live entry: move it to the closed-connection LRU so a
         * late lookup still resolves, and free its slot in the live map. */
        struct process_info *live = bpf_map_lookup_elem(&l7_connections, &key);
        if (live) {
            bpf_map_update_elem(&l7_closed_connections, &key, live, BPF_ANY);
            bpf_map_delete_elem(&l7_connections, &key);
        }
        return 0;
    }

    /* Try to get process info from socket_to_process map first
     * (captured earlier in tcp_v4_connect/tcp_v6_connect when we were in user context) */
    struct process_info *stored_info = bpf_map_lookup_elem(&socket_to_process, &sock_ptr);
    
    struct process_info info = {0};
    if (stored_info && stored_info->pid > 0) {
        /* Use the previously captured process info */
        __builtin_memcpy(&info, stored_info, sizeof(info));
    } else {
        /* Fall back to current context (may be kernel thread) */
        get_process_info(&info);
    }
    
    /* Store in l7_connections map for userspace queries */
    bpf_map_update_elem(&l7_connections, &key, &info, BPF_ANY);
    
    return 0;
}

/*
 * Kprobe handler for tcp_v4_connect
 * Called from userspace context when connect() syscall is made for IPv4.
 * This gives us accurate process information since we're in user context.
 */
SEC("kprobe/tcp_v4_connect")
int track_connect_v4(struct pt_regs *ctx) {
    struct sock *sk = (struct sock *)PT_REGS_PARM1(ctx);
    
    if (!sk) return 0;
    
    /* Store process info keyed by socket pointer - we'll merge this
     * with connection info when tcp_set_state is called */
    __u64 sock_ptr = (__u64)sk;
    struct process_info info = {0};
    get_process_info(&info);
    /* The time of the connect call: nonzero marks a row as the connector's */
    info.start_time = bpf_ktime_get_ns();
    
    /* Only store if we have a valid PID (not kernel context) */
    if (info.pid > 0) {
        bpf_map_update_elem(&socket_to_process, &sock_ptr, &info, BPF_ANY);
        __u64 id = bpf_get_current_pid_tgid();
        bpf_map_update_elem(&connect_in_progress, &id, &sock_ptr, BPF_ANY);
    }
    
    return 0;
}

/*
 * Kprobe handler for tcp_v6_connect
 * Called from userspace context when connect() syscall is made for IPv6.
 * This gives us accurate process information since we're in user context.
 */
SEC("kprobe/tcp_v6_connect")
int track_connect_v6(struct pt_regs *ctx) {
    struct sock *sk = (struct sock *)PT_REGS_PARM1(ctx);
    
    if (!sk) return 0;
    
    /* Store process info keyed by socket pointer - we'll merge this
     * with connection info when tcp_set_state is called */
    __u64 sock_ptr = (__u64)sk;
    struct process_info info = {0};
    get_process_info(&info);
    /* The time of the connect call: nonzero marks a row as the connector's */
    info.start_time = bpf_ktime_get_ns();
    
    /* Only store if we have a valid PID (not kernel context) */
    if (info.pid > 0) {
        bpf_map_update_elem(&socket_to_process, &sock_ptr, &info, BPF_ANY);
        __u64 id = bpf_get_current_pid_tgid();
        bpf_map_update_elem(&connect_in_progress, &id, &sock_ptr, BPF_ANY);
    }
    
    return 0;
}

/*
 * Return probes of tcp_v4_connect / tcp_v6_connect: a call that failed
 * before the handshake leaves a socket_to_process entry that no state change
 * retires; drop it. A call that succeeded keeps its entry for tcp_set_state.
 */
static __always_inline int connect_returned(struct pt_regs *ctx) {
    __u64 id = bpf_get_current_pid_tgid();
    __u64 *sock_ptr = bpf_map_lookup_elem(&connect_in_progress, &id);
    if (!sock_ptr) return 0;
    long ret = (long)PT_REGS_RC(ctx);
    if (ret != 0) {
        __u64 failed = *sock_ptr;
        bpf_map_delete_elem(&socket_to_process, &failed);
    }
    bpf_map_delete_elem(&connect_in_progress, &id);
    return 0;
}

SEC("kretprobe/tcp_v4_connect")
int track_connect_v4_ret(struct pt_regs *ctx) {
    return connect_returned(ctx);
}

SEC("kretprobe/tcp_v6_connect")
int track_connect_v6_ret(struct pt_regs *ctx) {
    return connect_returned(ctx);
}

/*
 * There is no __sk_free cleanup program: the loader never attached one
 * (__sk_free is static and may be inlined), so `socket_to_process` and
 * `l7_connections` were never cleaned and both filled up. Cleanup happens at
 * TCP_CLOSE in the tcp_set_state probe above, which is always attached.
 */

SEC("tracepoint/sched/sched_process_fork")
int trace_sched_fork(void *ctx)
{
    __u32 zero = 0;
    struct proc_tp_cfg *cfg = bpf_map_lookup_elem(&proc_tp_cfg, &zero);
    if (!cfg || !cfg->valid)
        return 0;

    __u32 child = tp_read_u32(ctx, cfg->fork_child_pid_off);
    /* The parent PROCESS. The tracepoint's parent_pid (cfg->fork_parent_pid_off)
     * is the forking thread's id: a fork from any thread but the main one (Go
     * runtimes, thread pools, a subprocess started off the main thread) named
     * a pid no process holds, and the lineage walk -- keyed by process --
     * stopped there. The tracepoint fires in the forking task's context, so
     * the current tgid is the parent process. */
    struct fork_record fork = {};
    fork.parent.pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    fork.parent.start_ns = current_process_time();
    fork.forked_ns = bpf_ktime_get_boot_ns();
    bpf_map_update_elem(&proc_parent, &child, &fork, BPF_ANY);
    note_current_task();

    struct proc_event *ev = bpf_ringbuf_reserve(&proc_events, sizeof(*ev), 0);
    if (!ev)
        return 0;
    ev->kind = PROC_EVENT_FORK;
    ev->pid = child;
    ev->ppid = fork.parent.pid;
    ev->start_ns = fork.forked_ns;
    ev->ppid_start_ns = fork.parent.start_ns;
    ev->requester_ppid = 0;
    ev->requester_uid = 0;
    ev->pad = 0;
    ev->uid = (__u32)(bpf_get_current_uid_gid() & 0xffffffff);
    __builtin_memset(ev->filename, 0, sizeof(ev->filename));
    tp_read_comm(ctx, cfg->fork_child_comm_off, cfg->fork_child_comm_data_loc,
                 ev->filename, 16);
    clear_image(ev);
    bpf_ringbuf_submit(ev, 0);
    return 0;
}

SEC("tracepoint/sched/sched_process_exec")
int trace_sched_exec(struct tp_sched_process_exec *ctx)
{
    /* An exec from another thread makes that one the main thread. */
    note_current_task();
    struct proc_event *ev = bpf_ringbuf_reserve(&proc_events, sizeof(*ev), 0);
    if (!ev)
        return 0;
    __u32 pid = ctx->pid;
    ev->kind = PROC_EVENT_EXEC;
    ev->pid = pid;
    /* The process that forked it; for one forked before the programs
     * attached, its parent now. */
    struct process_ref parent = {};
    struct fork_record *fork = bpf_map_lookup_elem(&proc_parent, &pid);
    if (fork)
        parent = fork->parent;
    else
        current_parent(&parent);
    ev->ppid = parent.pid;
    ev->start_ns = current_process_time();
    ev->ppid_start_ns = parent.start_ns;
    ev->requester_ppid = 0;
    ev->requester_uid = 0;
    ev->pad = 0;
    ev->uid = (__u32)(bpf_get_current_uid_gid() & 0xffffffff);
    __builtin_memset(ev->filename, 0, sizeof(ev->filename));
    /* __data_loc encoding: low 16 bits = offset of the string from the
     * start of the tracepoint record. */
    unsigned int off = ctx->__data_loc_filename & 0xFFFF;
    bpf_probe_read_kernel_str(ev->filename, sizeof(ev->filename),
                              (void *)ctx + off);
    /* The tracepoint fires once the exec has installed the new image: the
     * identity is the one it loaded. */
    fill_current_image(ev);
    bpf_ringbuf_submit(ev, 0);
    return 0;
}

SEC("tracepoint/sched/sched_process_exit")
int trace_sched_exit(void *ctx)
{
    /* Thread exits share this tracepoint; only report group leaders so
     * the stream mirrors process lifetimes. */
    __u64 id = bpf_get_current_pid_tgid();
    if ((__u32)id != (__u32)(id >> 32)) {
        /* A thread: no process event, but the fork tracepoint fired for its
         * creation too, so drop the child->parent row it wrote; otherwise
         * proc_parent fills up with the ids of exited threads and new forks
         * stop being recorded. */
        __u32 tid = (__u32)id;
        bpf_map_delete_elem(&proc_parent, &tid);
        return 0;
    }
    if (!kernel_types) {
        /* Its address may be another task's next. */
        __u64 task = bpf_get_current_task();
        bpf_map_delete_elem(&process_of_task, &task);
    }

    __u32 zero = 0;
    struct proc_tp_cfg *cfg = bpf_map_lookup_elem(&proc_tp_cfg, &zero);
    if (!cfg || !cfg->valid)
        return 0;

    __u32 pid = tp_read_u32(ctx, cfg->exit_pid_off);
    /* The parent survives the child; report it so exit events join the
     * same lineage as their exec, then drop the row. */
    struct process_ref parent = {};
    struct fork_record *fork = bpf_map_lookup_elem(&proc_parent, &pid);
    if (fork)
        parent = fork->parent;
    __u64 start_ns = current_process_time();
    bpf_map_delete_elem(&proc_parent, &pid);

    struct proc_event *ev = bpf_ringbuf_reserve(&proc_events, sizeof(*ev), 0);
    if (!ev)
        return 0;
    ev->kind = PROC_EVENT_EXIT;
    ev->pid = pid;
    ev->ppid = parent.pid;
    ev->start_ns = start_ns;
    ev->ppid_start_ns = parent.start_ns;
    ev->requester_ppid = 0;
    ev->requester_uid = 0;
    ev->pad = 0;
    ev->uid = (__u32)(bpf_get_current_uid_gid() & 0xffffffff);
    __builtin_memset(ev->filename, 0, sizeof(ev->filename));
    tp_read_comm(ctx, cfg->exit_comm_off, cfg->exit_comm_data_loc, ev->filename, 16);
    clear_image(ev);
    bpf_ringbuf_submit(ev, 0);
    return 0;
}

/*
 * Cross-process memory / task access monitoring hook (fail-open,
 * notify-only): every cross-process memory or task access goes through
 * ptrace_may_access(task, mode) -- ptrace attach, process_vm_readv/writev,
 * and every open of /proc/<pid>/mem, maps, environ, auxv, stack
 * (PTRACE_MODE_READ / _ATTACH, with the _FSCREDS / _REALCREDS flavours).
 * A kprobe on that function sees the attempt even when the kernel then
 * denies it, which is the interesting half for an observer. Only the
 * requester's and the target's tgids and starts, the requester's parent and
 * uid, the mode bits and the identity of the requester's image at the access
 * leave the kernel; the Rust side resolves the image paths of the processes
 * those starts name, and checks the requester's against that identity
 * (`image_view`).
 */

/* Installed by the loader: the sensor's own tgid (its /proc/<pid>/exe and
 * /proc/<pid>/status lookups go through ptrace_may_access too -- without
 * this filter the consumer's own resolution re-triggers the probe in a
 * feedback loop, measured at 26k events/s) and the PTRACE_MODE bits that
 * count. Default when absent: ATTACH only (0x02: /proc/<pid>/mem,
 * process_vm_readv/writev, ptrace attach); READ (0x01: exe, maps, environ,
 * cmdline readers such as ps / lsof / IDEs) is far too noisy for a
 * kernel-route signal and is covered by the procfs open-file route. */
struct task_access_cfg {
    __u32 self_tgid;
    __u32 mode_mask;
    /* The thread of the sensor that resolves the images of task-access
     * events (0 until it registers): its own lookups record, in
     * `image_view`, which image their target runs at that moment. Without
     * the kernel's types, the thread that looks the running processes up,
     * and the process it looks up now (`process_of_task`). */
    __u32 view_tid;
    __u32 view_pid;
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct task_access_cfg);
} task_access_cfg SEC(".maps");

/* What the sensor's resolving thread saw when it last looked a process up
 * through procfs (`/proc/<pid>/exe`): the identity of the image the process
 * ran at the access check of that lookup, and when (bpf_ktime_get_ns, the
 * CLOCK_MONOTONIC clock). The image path a task-access event carries is read
 * after the access, at delivery; comparing this identity with the one the
 * access recorded tells whether the path read names the image that made the
 * access or one the process took since. */
struct image_view {
    __u64 image_ino;
    __u64 seen_ns;
    __u32 image_dev;
    __u32 image_gen;
    __u32 image_valid;
    __u32 image_pad;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);   /* target tgid */
    __type(value, struct image_view);
} image_view SEC(".maps");

#define PTRACE_MODE_ATTACH_BIT 0x02

static __always_inline void note_image_view(struct task_struct___local *target)
{
    __u32 target_tgid = 0;
    if (bpf_core_read(&target_tgid, sizeof(target_tgid), &target->tgid) || target_tgid == 0)
        return;
    struct image_view view = {};
    view.seen_ns = bpf_ktime_get_ns();
    struct image_id id = {};
    if (read_task_image(target, &id)) {
        view.image_ino = id.ino;
        view.image_dev = id.dev;
        view.image_gen = id.gen;
        view.image_valid = 1;
    }
    bpf_map_update_elem(&image_view, &target_tgid, &view, BPF_ANY);
}

static __always_inline int report_task_access(struct task_struct___local *target, __u32 mode)
{
    if (!target)
        return 0;
    __u64 id = bpf_get_current_pid_tgid();
    __u32 requester = (__u32)(id >> 32);
    __u32 zero = 0;
    struct task_access_cfg *cfg = bpf_map_lookup_elem(&task_access_cfg, &zero);
    if (cfg && cfg->self_tgid && cfg->self_tgid == requester) {
        /* The sensor's own lookups are never reported; the resolving
         * thread's record what their target runs now (any mode: the
         * `/proc/<pid>/exe` read is a READ check). */
        if (cfg->view_tid && cfg->view_tid == (__u32)id) {
            if (kernel_types)
                note_image_view(target);
            else if (cfg->view_pid)
                note_process_task((__u64)target, cfg->view_pid, bpf_ktime_get_boot_ns());
        }
        return 0;
    }
    __u32 mode_mask = cfg && cfg->mode_mask ? cfg->mode_mask : PTRACE_MODE_ATTACH_BIT;
    if ((mode & mode_mask) == 0)
        return 0;
    struct process_ref accessed = {};
    if (kernel_types) {
        __u32 target_tgid = 0;
        if (bpf_core_read(&target_tgid, sizeof(target_tgid), &target->tgid) || target_tgid == 0)
            return 0;
        accessed.pid = target_tgid;
        accessed.start_ns = read_process_start(target);
    } else {
        /* A target that is not known is reported without its pid. */
        __u64 task = (__u64)target;
        if (task == bpf_get_current_task())
            return 0;
        struct process_ref *known = bpf_map_lookup_elem(&process_of_task, &task);
        if (known)
            accessed = *known;
    }
    /* Reading one's own /proc/self/* is not cross-process access. */
    if (accessed.pid == requester)
        return 0;

    struct proc_event *ev = bpf_ringbuf_reserve(&proc_events, sizeof(*ev), 0);
    if (!ev)
        return 0;
    ev->kind = PROC_EVENT_TASK_ACCESS;
    ev->pid = requester;
    ev->ppid = accessed.pid;
    ev->uid = mode;
    /* Who the requester is, here and not in userspace afterwards: it may
     * have ended by then, and its pid may be another process's. */
    struct process_ref parent = {};
    current_parent(&parent);
    ev->start_ns = current_process_time();
    ev->ppid_start_ns = accessed.start_ns;
    ev->requester_ppid = parent.pid;
    ev->requester_uid = (__u32)(bpf_get_current_uid_gid() & 0xffffffff);
    ev->pad = 0;
    __builtin_memset(ev->filename, 0, sizeof(ev->filename));
    if (kernel_types)
        bpf_core_read_str(ev->filename, sizeof(ev->filename), &target->comm);
    /* The requester's image at the access: the probe runs in its context. */
    fill_current_image(ev);
    bpf_ringbuf_submit(ev, 0);
    return 0;
}

SEC("kprobe/ptrace_may_access")
int trace_ptrace_may_access(struct pt_regs *ctx)
{
    struct task_struct___local *target =
        (struct task_struct___local *)PT_REGS_PARM1(ctx);
    __u32 mode = (__u32)PT_REGS_PARM2(ctx);
    return report_task_access(target, mode);
}

/*
 * BPF-LSM observe hook: the same check, at the security
 * layer. `ptrace_access_check(child, mode)` is the LSM hook every
 * ptrace_may_access() call goes through; a stable attach point (no symbol
 * dependence) and the place a future enforce mode would return -EPERM
 * from. Observe only: always returns 0 (allow). The loader uses it as the
 * FALLBACK when the kprobe cannot attach, never alongside it: LSM hooks run
 * in boot-line order and stop at the first refusal, and `bpf` is last, so
 * an access Yama or AppArmor denies never reaches this hook while the
 * kprobe still sees the attempt (verified on the Lima VM, 2026-09-08).
 * LSM programs receive their arguments as a u64 array.
 */
SEC("lsm/ptrace_access_check")
int lsm_ptrace_access_check(unsigned long long *ctx)
{
    struct task_struct___local *target = (struct task_struct___local *)ctx[0];
    __u32 mode = (__u32)ctx[1];
    report_task_access(target, mode);
    return 0;
}

/*
 * cgroup-BPF egress observe: kernel-time egress intent per process.
 * `cgroup/connect{4,6}` fires at connect(2) (TCP and connected UDP),
 * `cgroup/sendmsg{4,6}` at every unconnected UDP send (DNS queries
 * included) -- which process asked for which DNS name, and the attach
 * point a future cgroup deny would return 0 from. Observe only:
 * every program returns 1 (allow). The programs run for the whole cgroup
 * tree they are attached to (the root). The loader attaches them as plain
 * BPF links in Single mode: the link API rejects the allow-multi flag, and
 * links coexist with systemd's and container managers' own programs anyway.
 *
 * Volume guard: an LRU keyed by (tgid, family, proto, port, addr) drops
 * repeats within NET_INTENT_WINDOW_NS, so a chatty UDP flow costs one
 * event per second, and the sensor's own traffic (task_access_cfg
 * self_tgid) is never reported.
 */
struct bpf_sock_addr___local {
    __u32 user_family;
    __u32 user_ip4;
    __u32 user_ip6[4];
    __u32 user_port;
    __u32 family;
    __u32 type;
    __u32 protocol;
};

#define PROC_EVENT_NET_CONNECT 5
#define NET_INTENT_WINDOW_NS 1000000000ULL

struct net_intent_key {
    __u32 tgid;
    __u32 dst[4];
    __u16 port;
    __u8 family;
    __u8 proto;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 8192);
    __type(key, struct net_intent_key);
    __type(value, __u64);
} net_intent_seen SEC(".maps");

/* `is_v6` is a compile-time constant per program: the verifier allows a
 * connect4/sendmsg4 program to touch only user_ip4 and a v6 program only
 * user_ip6, so the branch must fold away, not be taken at run time. */
static __always_inline int report_net_intent(struct bpf_sock_addr___local *ctx, const int is_v6)
{
    __u64 id = bpf_get_current_pid_tgid();
    __u32 tgid = (__u32)(id >> 32);
    if (tgid == 0)
        return 1;
    __u32 zero = 0;
    struct task_access_cfg *cfg = bpf_map_lookup_elem(&task_access_cfg, &zero);
    if (cfg && cfg->self_tgid && cfg->self_tgid == tgid)
        return 1;

    struct net_intent_key key = {};
    key.tgid = tgid;
    key.family = is_v6 ? 10 : 2;
    key.proto = (__u8)ctx->protocol;
    key.port = (__u16)ctx->user_port; /* network byte order, as delivered */
    if (is_v6) {
        key.dst[0] = ctx->user_ip6[0];
        key.dst[1] = ctx->user_ip6[1];
        key.dst[2] = ctx->user_ip6[2];
        key.dst[3] = ctx->user_ip6[3];
    } else {
        key.dst[0] = ctx->user_ip4;
    }
    __u64 now = bpf_ktime_get_ns();
    __u64 *seen = bpf_map_lookup_elem(&net_intent_seen, &key);
    if (seen && now - *seen < NET_INTENT_WINDOW_NS)
        return 1;
    bpf_map_update_elem(&net_intent_seen, &key, &now, BPF_ANY);

    struct proc_event *ev = bpf_ringbuf_reserve(&proc_events, sizeof(*ev), 0);
    if (!ev)
        return 1;
    ev->kind = PROC_EVENT_NET_CONNECT;
    ev->pid = tgid;
    ev->ppid = 0;
    ev->start_ns = bpf_ktime_get_boot_ns();
    ev->ppid_start_ns = 0;
    ev->requester_ppid = 0;
    ev->requester_uid = 0;
    ev->pad = 0;
    ev->uid = (__u32)(bpf_get_current_uid_gid() & 0xffffffff);
    __builtin_memset(ev->filename, 0, sizeof(ev->filename));
    /* Packed destination in the text slot: family, proto, port (network
     * order, 2 bytes), addr (16 bytes), then the comm. */
    ev->filename[0] = (char)key.family;
    ev->filename[1] = (char)key.proto;
    __builtin_memcpy(&ev->filename[2], &key.port, 2);
    __builtin_memcpy(&ev->filename[4], key.dst, 16);
    bpf_get_current_comm(&ev->filename[20], 16);
    clear_image(ev);
    bpf_ringbuf_submit(ev, 0);
    return 1;
}

SEC("cgroup/connect4")
int cg_connect4(struct bpf_sock_addr___local *ctx) { return report_net_intent(ctx, 0); }
SEC("cgroup/connect6")
int cg_connect6(struct bpf_sock_addr___local *ctx) { return report_net_intent(ctx, 1); }
SEC("cgroup/sendmsg4")
int cg_sendmsg4(struct bpf_sock_addr___local *ctx) { return report_net_intent(ctx, 0); }
SEC("cgroup/sendmsg6")
int cg_sendmsg6(struct bpf_sock_addr___local *ctx) { return report_net_intent(ctx, 1); }

/* Our own code. The kernel offers some helpers to GPL-compatible programs only. */
char LICENSE[] SEC("license") = "Dual MIT/GPL";
