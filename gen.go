package main

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target bpfel egress bpf/egress.c
