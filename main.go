package main
import (
	"fmt"
	"log"
	"time"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"net"
	"encoding/binary"
)

// intToIP unpacks the raw 4-byte IPv4 address (stored in network byte order by Linux)
// into a human-readable net.IP like "1.1.1.1".
func intToIP(ip uint32) net.IP {
    b := make([]byte, 4)
    binary.LittleEndian.PutUint32(b, ip)
    return net.IP(b)
}

func main() {
	// 1. Lift the old 64KB pinned-RAM quota (for kernels < 5.11).
	//    Not a mutex! On Linux 5.11+, K8s cgroup memory limits still cap BPF RAM.
	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatalf("failed to remove memlock: %v", err)
	}

	// 2. Load the compiled eBPF bytecode + BPF maps into the Linux kernel.
	//    This is the moment the eBPF Verifier inspects our C code!
	var objs egressObjects
	if err := loadEgressObjects(&objs, nil); err != nil {
		log.Fatalf("loading objects: %v", err)
	}
	defer objs.Close()

	// 3. Plug our eBPF hook into the root cgroup v2 egress checkpoint.
	//    Returns a kernel bpf_link (file descriptor): when closed (or when this
	//    process exits), the kernel automatically detaches our hook.
	l, err := link.AttachCgroup(link.CgroupOptions{
		Path:    "/sys/fs/cgroup",
		Attach:  ebpf.AttachCGroupInetEgress,
		Program: objs.CountEgress,
	})
	if err != nil {
		log.Fatalf("attaching cgroup: %v", err)
	}
	defer l.Close()

	fmt.Println("Counting egress bytes... Press Ctrl+C to exit.")

	// 4. Control-plane poller: every 2s, walk all rows in our in-kernel LRU_PERCPU_HASH map
	//    instead of streaming every single packet to userspace.
	for range time.Tick(2 * time.Second) {
		var key egressFlowKey
		// One slice element per CPU core (each core's private "notebook" from the PERCPU map).
		var perCPU []egressFlowValue
		cgroupMap := buildCgroupMap("/sys/fs/cgroup")
		iter := objs.EgressBytes.Iterate()

		for iter.Next(&key, &perCPU) {
			var totalBytes uint64
			var totalPackets uint64
			// Sum all CPU notebooks together into one clean total for this (cgroup, dst_ip) flow.
			for _, v := range perCPU {
				totalBytes += v.Bytes
				totalPackets += v.Packets
			}
			readableIp := intToIP(key.DstIp)
			name := cgroupMap[key.CgroupId]
			if name == "" {
				name = "unknown"
			}

			fmt.Printf("cgroup=%s  dst=%s  bytes=%d  packets=%d\n", name, readableIp, totalBytes, totalPackets)
		}
	}
}
