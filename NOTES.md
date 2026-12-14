# eBPF Learning Notes (`kube-egress-meter`)

Quick, sticky mental models captured along the way so nothing is ever forgotten.

---

## Core Architecture Pattern
- **Data Plane (tiny C in kernel) vs. Control Plane (Go in userspace):** Keep the hot path (every packet) dumb, fast, and allocation-free—just count bytes into a BPF map. Push all smart work (Kubernetes API, zones, Prometheus/OTel) to Go polling every few seconds. Same pattern as Envoy, Cilium, and hardware routers.
- **Middleware, not replacement:** `SEC("cgroup_skb/egress")` doesn't replace Linux networking—it's a middleware hook on outbound packets. When our Go daemon exits, the kernel closes the `bpf_link` FD and cleanly unplugs the hook.

## Kernel Safety & Blast Radius
- **eBPF Verifier (`if (value)`):** Touching a `NULL` pointer in kernel space causes a **kernel panic (server crash)**. The verifier refuses to load your code unless you prove pointers are non-NULL before dereferencing them.
- **Gatekeeper Verdict (`return 1` vs `return 0`):** `1` = allow packet, `0` = drop packet. Returning `0` on `/sys/fs/cgroup` instantly cuts off all outbound traffic (SSH, DNS, K8s API)—and is literally how eBPF firewalls enforce `NetworkPolicy`.
- **CO-RE & `vmlinux.h`:** Auto-generated from `/sys/kernel/btf/vmlinux` via `bpftool`. Gives one portable dictionary of kernel structs so the same binary runs across Ubuntu, Amazon Linux, and IONOS nodes without kernel headers installed.

## Memory & Maps
- **`rlimit.RemoveMemlock()`:** *Not* a mutex! "Memlock" = RAM pinned so the OS never swaps BPF maps to disk. Older kernels (< 5.11) capped pinned RAM at 64 KB; this lifts that cap. On Linux 5.11+, K8s `resources.limits.memory` still caps BPF RAM via cgroups.
- **`BPF_MAP_TYPE_LRU_PERCPU_HASH`:**
  - **HASH:** Key-value table (like in-kernel Redis) keyed by `{ cgroup_id, dst_ip }`.
  - **LRU (Least Recently Used):** Picture a **bookshelf with 65,536 slots**—every active IP moves to the front; when full, the dustiest entry at the back gets evicted so RAM stays strictly capped (same trick as Redis/CDN/CPU caches).
  - **PERCPU (Per-Core Sharded Counters):** Picture **4 cashiers (4 CPU cores)**. Instead of fighting over 1 shared notebook (needing atomic locks), each CPU writes to its **own private notebook**—zero collisions, zero locks! Every few seconds, Go simply sums all 4 notebooks (`cpu0 + cpu1 + cpu2 + cpu3`). Same pattern used by Linux, Envoy, and high-throughput load balancers.
- **Struct Padding (`__u32 pad` + `= {}`):** The kernel hashes all raw bytes of a map key struct. Zero-initializing with `= {}` and explicit padding prevents hidden garbage bytes from creating duplicate keys.

## Linux Networking Primitives
- **`skb` (Socket Buffer / `struct __sk_buff`):** Linux's shipping box for a single network packet (holds raw IP/TCP/UDP bytes + metadata like `skb->len` and `skb->family`).
- **`cgroups` (from Docker/K8s):** Every process on Linux—not just containers (`systemd` services, SSH shells, AND K8s pods)—lives inside a folder under `/sys/fs/cgroup/...`.
  - Attaching to the root `/sys/fs/cgroup` automatically inherits down to **all child cgroups**.
  - **`cgroup_id` is literally the folder's inode number!** You can verify any `cgroup_id` live with `find /sys/fs/cgroup -inum <id>`.
- **Network Byte Order (`intToIP`):** The Linux kernel gives us IPv4 `iph.daddr` as 4 raw bytes packed inside a `uint32`; Go unpacks those 4 bytes into `"1.1.1.1"` with `binary.LittleEndian.PutUint32`.

## Beyond Networking: The 4 Pillars of eBPF
Every eBPF tool uses the same `tiny C hook -> BPF Map -> Go brain` pattern across 4 major areas:
1. **Networking (`cgroup_skb`, `XDP`, `TC`):** Metering, firewalls, load balancing, DDoS drops *(Cilium, Calico eBPF, `kube-egress-meter`)*.
2. **Runtime Security (`tracepoints`, `LSM`):** Catch/block container shells, `/etc/shadow` reads, K8s token theft *(Tetragon, Falco)*.
3. **Zero-Code App Observability (`uprobes`):** Hook inside running apps (OpenSSL, HTTP, Postgres) with zero code changes *(Grafana Beyla / OBI, Pixie)*.
4. **CPU / Disk / Scheduling (`perf_event`, `kprobes`, `sched_ext`):** `<1%` CPU flame graphs *(Pyroscope, Parca)* and custom schedulers.
