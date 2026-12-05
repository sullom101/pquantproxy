//go:build race

package loadtest

// The race detector makes code several times slower, so latency budgets
// are not checked under it.
const raceEnabled = true
