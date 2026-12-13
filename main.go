package main
import (
	"fmt"
	"log"
	"time"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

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

	// 4. Control-plane poller: read the aggregated counter from kernel space
	//    every 2s (instead of streaming every packet to userspace).
	for range time.Tick(2 * time.Second) {
		var total uint64
		// Read slot 0 from our BPF map into `total` (&total = pointer so Go can fill it).
		if err := objs.EgressBytes.Lookup(uint32(0), &total); err != nil {
			log.Printf("lookup failed: %v", err)
			continue
		}
		fmt.Printf("Egress bytes: %d\n", total)
	}
}
