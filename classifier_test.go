package main

import (
	"net/netip"
	"testing"
)

func TestClassifyFlow(t *testing.T) {
	srcA := PodInfo{Namespace: "default", Name: "client-a", Zone: "az-a"}
	sameAZPod := PodInfo{Namespace: "default", Name: "api-a", Zone: "az-a"}
	crossAZPod := PodInfo{Namespace: "default", Name: "server-b", Zone: "az-b"}
	unlabeledPod := PodInfo{Namespace: "kube-system", Name: "coredns", Zone: ""}

	tests := []struct {
		name      string
		src       PodInfo
		dstIP     string
		dst       PodInfo
		isPod     bool
		wantClass string
		wantSkip  bool
	}{
		{
			name:     "loopback skipped",
			src:      srcA,
			dstIP:    "127.0.0.1",
			wantSkip: true,
		},
		{
			name:     "pod to self skipped",
			src:      srcA,
			dstIP:    "10.244.1.5",
			dst:      srcA,
			isPod:    true,
			wantSkip: true,
		},
		{
			name:      "same-az pod to pod",
			src:       srcA,
			dstIP:     "10.244.1.9",
			dst:       sameAZPod,
			isPod:     true,
			wantClass: "same-az",
		},
		{
			name:      "cross-az pod to pod",
			src:       srcA,
			dstIP:     "10.244.2.5",
			dst:       crossAZPod,
			isPod:     true,
			wantClass: "cross-az",
		},
		{
			name:      "unlabeled zone pod to pod",
			src:       srcA,
			dstIP:     "10.244.0.2",
			dst:       unlabeledPod,
			isPod:     true,
			wantClass: "intra-cluster",
		},
		{
			name:      "private non-pod ip",
			src:       srcA,
			dstIP:     "10.96.0.1",
			isPod:     false,
			wantClass: "private-network",
		},
		{
			name:      "public internet egress",
			src:       srcA,
			dstIP:     "1.1.1.1",
			isPod:     false,
			wantClass: "internet",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := classifyFlow(tc.src, netip.MustParseAddr(tc.dstIP), tc.dst, tc.isPod)
			if got.Skip != tc.wantSkip {
				t.Fatalf("Skip = %v, want %v", got.Skip, tc.wantSkip)
			}
			if !tc.wantSkip && got.TrafficClass != tc.wantClass {
				t.Fatalf("TrafficClass = %q, want %q", got.TrafficClass, tc.wantClass)
			}
		})
	}
}
