//go:build integration

package integration

import "testing"

// TestContainerLimits checks that a guard in a container follows its CPU
// limit (Go sets GOMAXPROCS from the cgroup) and the memory limit the chart
// passes as PQUANTPROXY_MEMORY_LIMIT_MIB (90% of it becomes the Go soft limit).
// compose.yaml gives guard-inline 2 CPUs and 256 MiB.
func TestContainerLimits(t *testing.T) {
	l, _ := status(t, "guard-inline")["limits"].(map[string]any)
	if got, _ := l["gomaxprocs"].(float64); got != 2 {
		t.Errorf("gomaxprocs = %v, want 2 (the container's CPU limit)", l["gomaxprocs"])
	}
	want := float64(256<<20) * 0.9
	if got, _ := l["memory_limit_bytes"].(float64); got < want-1<<20 || got > want+1<<20 {
		t.Errorf("memory_limit_bytes = %v, want about %v", l["memory_limit_bytes"], want)
	}
}
