package main

import "net/netip"

// FlowClassification holds the FinOps classification for one outbound pod flow.
type FlowClassification struct {
	TrafficClass string // same-az | cross-az | intra-cluster | private-network | internet
	SrcZone      string
	DstName      string
	DstZone      string
	Skip         bool // true for loopback / pod-to-self traffic
}

// classifyFlow maps a (srcPod, dstIP, optional dstPod) tuple into a FinOps traffic class.
func classifyFlow(srcPod PodInfo, dstIP netip.Addr, dstPod PodInfo, isPod bool) FlowClassification {
	// 1. Skip loopback (127.0.0.0/8) and pod-to-self traffic (zero cloud cost, pure noise).
	if dstIP.IsLoopback() || (isPod && srcPod.Namespace == dstPod.Namespace && srcPod.Name == dstPod.Name) {
		return FlowClassification{Skip: true}
	}

	srcZone := srcPod.Zone
	if srcZone == "" {
		srcZone = "unknown"
	}

	// 2. Pod-to-Pod traffic inside the cluster.
	if isPod {
		dstZone := dstPod.Zone
		if dstZone == "" {
			dstZone = "unknown"
		}
		class := "intra-cluster"
		if srcZone != "unknown" && dstZone != "unknown" {
			if srcZone == dstZone {
				class = "same-az"
			} else {
				class = "cross-az"
			}
		}
		return FlowClassification{
			TrafficClass: class,
			SrcZone:      srcZone,
			DstName:      dstPod.Namespace + "/" + dstPod.Name,
			DstZone:      dstZone,
		}
	}

	// 3. Non-Pod destination: private VPC/LAN/Node/Service IP vs. public Internet egress.
	if dstIP.IsPrivate() || dstIP.IsLinkLocalUnicast() {
		return FlowClassification{
			TrafficClass: "private-network",
			SrcZone:      srcZone,
			DstName:      dstIP.String(),
			DstZone:      "private",
		}
	}

	return FlowClassification{
		TrafficClass: "internet",
		SrcZone:      srcZone,
		DstName:      dstIP.String(),
		DstZone:      "external",
	}
}
