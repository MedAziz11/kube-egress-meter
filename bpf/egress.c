#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

struct flow_key {
    __u64 cgroup_id; // who sent it (maps to a k8s Pod later)
    __u32 dst_ip; // Where it went (IPv4)
    __u32 pad; // Keeps struct 16-byte aligned with zero uninitialized padding bytes
};

struct flow_value {
    __u64 bytes; // How many bytes were sent to that destination
    __u64 packets; // How many packets were sent to that destination
};

// 1. Our shared "in-kernel Redis hash": stores (bytes, packets) per (cgroup_id, dst_ip).
//    LRU = bounded RAM (evicts oldest unused flow when full).
//    PERCPU = each CPU core writes to its own slot (zero locks!).
struct {
    __uint(type, BPF_MAP_TYPE_LRU_PERCPU_HASH);
    __uint(max_entries, 65536); // Hard RAM cap: max active (cgroup, dst_ip) flows
    __type(key, struct flow_key);
    __type(value, struct flow_value);
} egress_bytes SEC(".maps");

// 2. Kernel middleware hook: doesn't replace Linux networking, just intercepts every
//    outbound packet leaving the attached cgroup to count its bytes (like an electricity meter).
//    When our Go daemon exits, the kernel cleanly unplugs this hook.
SEC("cgroup_skb/egress")
int count_egress(struct __sk_buff *skb) {

    if (skb->family != 2) return 1; // (2 = IPv4 / AF_INET) // Only count IPv4 packets, ignore IPv6 and others
    struct iphdr iph;
    if (bpf_skb_load_bytes(skb, 0, &iph, sizeof(iph)) < 0) return 1; // Load the IPv4 header from the packet into iph
    struct flow_key key = {};
    key.cgroup_id = bpf_get_current_cgroup_id(); // Get the cgroup ID of the process that sent this packet (maps to a k8s Pod later)
    key.dst_ip = iph.daddr; // Get the destination IP address from the IPv4 header
    
    struct flow_value *value = bpf_map_lookup_elem(&egress_bytes, &key); // Look up the current count for this (cgroup_id, dst_ip) pair
    // Verifier rule: dereferencing NULL in kernel space causes a kernel panic,
    // so the eBPF verifier rejects the program unless we check `if (value)` first.
    if (value) {
        value->bytes += skb->len; // PERCPU map = no locks needed!
        value->packets += 1;
    } else {
        struct flow_value new_value = { .bytes = skb->len, .packets = 1 };
        bpf_map_update_elem(&egress_bytes, &key, &new_value, BPF_ANY);
    }

    // Gatekeeper verdict: 1 = ALLOW packet, 0 = DROP packet.
    // Returning 0 on /sys/fs/cgroup would instantly cut off all outbound traffic (SSH, DNS, K8s API)!
    return 1;
}

// 3. Required by the Linux kernel to call BPF helper functions
char LICENSE[] SEC("license") = "Dual BSD/GPL";