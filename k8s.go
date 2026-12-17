package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	v1 "k8s.io/api/core/v1"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/tools/clientcmd"
)

const zoneLabel = "topology.kubernetes.io/zone"

// PodInfo holds the Kubernetes metadata we attach to every eBPF flow.
type PodInfo struct {
	Namespace string
	Name      string
	NodeName  string
	Zone      string
}

// K8sCache is an in-memory phonebook synced via SharedInformers (zero API calls per packet).
type K8sCache struct {
	mu       sync.RWMutex
	nodeZone map[string]string  // nodeName -> AZ (e.g. "az-a")
	byUID    map[string]PodInfo // podUID   -> PodInfo (source attribution via cgroup)
	byIP     map[string]PodInfo // podIP    -> PodInfo (destination attribution via dst_ip)
}

func NewK8sCache(ctx context.Context) (*K8sCache, error) {
	restConfig, err := loadKubeConfig()
	if err != nil {
		return nil, err
	}

	clientset, err := kubernetes.NewForConfig(restConfig)
	if err != nil {
		return nil, fmt.Errorf("creating k8s clientset: %w", err)
	}

	c := &K8sCache{
		nodeZone: make(map[string]string),
		byUID:    make(map[string]PodInfo),
		byIP:     make(map[string]PodInfo),
	}

	// 0 resync = pure event-driven Watch stream (no redundant periodic full Lists).
	factory := informers.NewSharedInformerFactory(clientset, 0)

	// 1. Node informer: tracks each node's Availability Zone.
	factory.Core().V1().Nodes().Informer().AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    func(obj any) { c.upsertNode(obj) },
		UpdateFunc: func(_, newObj any) { c.upsertNode(newObj) },
		DeleteFunc: func(obj any) { c.deleteNode(obj) },
	})

	// 2. Pod informer: tracks podUID -> PodInfo and podIP -> PodInfo.
	factory.Core().V1().Pods().Informer().AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    func(obj any) { c.upsertPod(nil, obj) },
		UpdateFunc: func(oldObj, newObj any) { c.upsertPod(oldObj, newObj) },
		DeleteFunc: func(obj any) { c.deletePod(obj) },
	})

	factory.Start(ctx.Done())
	// Wait until initial Node + Pod snapshots are loaded into RAM before reading flows.
	synced := factory.WaitForCacheSync(ctx.Done())
	for typ, ok := range synced {
		if !ok {
			return nil, fmt.Errorf("failed to sync k8s informer cache for %v", typ)
		}
	}

	return c, nil
}

func loadKubeConfig() (*rest.Config, error) {
	// Works automatically when deployed as a DaemonSet inside Kubernetes.
	if cfg, err := rest.InClusterConfig(); err == nil {
		return cfg, nil
	}
	// Local dev fallback: check KUBECONFIG env var first (handy when running with sudo!).
	kubeconfig := os.Getenv("KUBECONFIG")
	if kubeconfig == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("finding home dir for kubeconfig: %w", err)
		}
		kubeconfig = filepath.Join(home, ".kube", "config")
	}
	return clientcmd.BuildConfigFromFlags("", kubeconfig)
}

func (c *K8sCache) upsertNode(obj any) {
	node, ok := obj.(*v1.Node)
	if !ok {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.nodeZone[node.Name] = node.Labels[zoneLabel]
}

func (c *K8sCache) deleteNode(obj any) {
	node, ok := unwrapNode(obj)
	if !ok {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.nodeZone, node.Name)
}

func (c *K8sCache) upsertPod(oldObj, newObj any) {
	pod, ok := newObj.(*v1.Pod)
	if !ok {
		return
	}

	info := PodInfo{
		Namespace: pod.Namespace,
		Name:      pod.Name,
		NodeName:  pod.Spec.NodeName,
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	// If the Pod's IP changed on UpdateFunc, remove the stale IP entry first.
	if oldPod, ok := oldObj.(*v1.Pod); ok && oldPod.Status.PodIP != "" && oldPod.Status.PodIP != pod.Status.PodIP {
		delete(c.byIP, oldPod.Status.PodIP)
	}

	c.byUID[string(pod.UID)] = info
	// Skip HostNetwork pods (e.g. kube-proxy/kindnet) so they don't hijack the Node's IP.
	if pod.Status.PodIP != "" && !pod.Spec.HostNetwork {
		c.byIP[pod.Status.PodIP] = info
	}
}

func (c *K8sCache) deletePod(obj any) {
	pod, ok := unwrapPod(obj)
	if !ok {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.byUID, string(pod.UID))
	if pod.Status.PodIP != "" && !pod.Spec.HostNetwork {
		delete(c.byIP, pod.Status.PodIP)
	}
}

// LookupByUID resolves a Pod UID (from /sys/fs/cgroup) to PodInfo + live Node Zone.
func (c *K8sCache) LookupByUID(uid string) (PodInfo, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	info, ok := c.byUID[uid]
	if !ok {
		return PodInfo{}, false
	}
	// Resolve Zone dynamically so Node/Pod informer arrival order never matters.
	info.Zone = c.nodeZone[info.NodeName]
	return info, true
}

// LookupByIP resolves a destination Pod IP to PodInfo + live Node Zone.
func (c *K8sCache) LookupByIP(ip string) (PodInfo, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	info, ok := c.byIP[ip]
	if !ok {
		return PodInfo{}, false
	}
	info.Zone = c.nodeZone[info.NodeName]
	return info, true
}

// unwrapPod handles client-go's DeletedFinalStateUnknown wrapper when a Watch misses a delete.
func unwrapPod(obj any) (*v1.Pod, bool) {
	if pod, ok := obj.(*v1.Pod); ok {
		return pod, true
	}
	tombstone, ok := obj.(cache.DeletedFinalStateUnknown)
	if !ok {
		return nil, false
	}
	pod, ok := tombstone.Obj.(*v1.Pod)
	return pod, ok
}

func unwrapNode(obj any) (*v1.Node, bool) {
	if node, ok := obj.(*v1.Node); ok {
		return node, true
	}
	tombstone, ok := obj.(cache.DeletedFinalStateUnknown)
	if !ok {
		return nil, false
	}
	node, ok := tombstone.Obj.(*v1.Node)
	return node, ok
}
