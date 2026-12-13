#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

// 1. Our shared "in-kernel Redis box": a 1-slot array storing total egress bytes.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} egress_bytes SEC(".maps");

// 2. Kernel middleware hook: doesn't replace Linux networking, just intercepts every
//    outbound packet leaving the attached cgroup to count its bytes (like an electricity meter).
//    When our Go daemon exits, the kernel cleanly unplugs this hook.
SEC("cgroup_skb/egress")
int count_egress(struct __sk_buff *skb) {
    __u32 key = 0;

    // Look up slot 0 in our BPF map (returns a pointer to the __u64 value, or NULL)
    __u64 *val = bpf_map_lookup_elem(&egress_bytes, &key);

    // Verifier rule: dereferencing NULL in kernel space causes a kernel panic,
    // so the eBPF verifier rejects the program unless we prove `val != NULL` first.
    if (val) {
        __sync_fetch_and_add(val, skb->len);
    }

    // Gatekeeper verdict: 1 = ALLOW packet, 0 = DROP packet.
    // Returning 0 on /sys/fs/cgroup would instantly cut off all outbound traffic (SSH, DNS, K8s API)!
    return 1;
}

// 3. Required by the Linux kernel to call BPF helper functions
char LICENSE[] SEC("license") = "Dual BSD/GPL";