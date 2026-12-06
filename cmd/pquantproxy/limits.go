package main

import (
	"fmt"
	"runtime/debug"
	"strconv"
	"strings"
)

// memoryLimitEnv carries the container's memory limit in MiB. The Helm
// chart fills it from resources.limits.memory (a resourceFieldRef with
// divisor 1Mi), because a resourceFieldRef cannot write a GOMEMLIMIT value
// with a unit.
const memoryLimitEnv = "PQUANTPROXY_MEMORY_LIMIT_MIB"

// memoryLimitShare is the part of the container's limit given to the Go
// heap. The rest is for stacks, the runtime and the operating system, so
// the garbage collector works harder before the container is killed.
const memoryLimitShare = 0.9

// memoryLimitFrom returns the soft memory limit to set, in bytes, and
// where it came from. It returns 0 when GOMEMLIMIT is set (the Go runtime
// already applied it) or nothing is set.
func memoryLimitFrom(lookup func(string) (string, bool)) (int64, string, error) {
	if v, ok := lookup("GOMEMLIMIT"); ok && strings.TrimSpace(v) != "" {
		return 0, "GOMEMLIMIT", nil
	}
	v, ok := lookup(memoryLimitEnv)
	if !ok || strings.TrimSpace(v) == "" {
		return 0, "", nil
	}
	mib, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	if err != nil || mib <= 0 || mib > 1<<40 {
		return 0, "", fmt.Errorf("%s must be a whole number of MiB, for example 512; got %q", memoryLimitEnv, v)
	}
	return int64(float64(mib<<20) * memoryLimitShare), memoryLimitEnv, nil
}

// applyMemoryLimit sets the Go soft memory limit from the environment.
func applyMemoryLimit(lookup func(string) (string, bool)) error {
	limit, _, err := memoryLimitFrom(lookup)
	if err != nil {
		return err
	}
	if limit > 0 {
		debug.SetMemoryLimit(limit)
	}
	return nil
}
