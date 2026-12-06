// Package metrics keeps counters, gauges and histograms with labels and
// writes them in the Prometheus text format (version 0.0.4), without any
// third-party client library.
//
// Every metric has a cap on label combinations (series). Past the cap, new
// label values are folded into the value "other" and
// pquantproxy_metrics_label_overflow_total counts the folds, so a flood of
// unexpected values (client IDs chosen by callers, for example) cannot
// exhaust memory.
//
// What it trusts: nothing. Label values may come from requests; they are
// escaped on output and capped in number.
package metrics

import (
	"fmt"
	"io"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// DefaultMaxSeries caps label combinations per metric.
const DefaultMaxSeries = 1000

// Other is the label value used once a metric reaches its series cap.
const Other = "other"

// DefaultBuckets suit request latencies in seconds, from 0.5 ms to 10 s.
var DefaultBuckets = []float64{0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}

type kind int

const (
	counterKind kind = iota
	gaugeKind
	histogramKind
)

func (k kind) String() string {
	return [...]string{"counter", "gauge", "histogram"}[k]
}

// Registry holds metrics and writes them out.
type Registry struct {
	mu       sync.Mutex
	metrics  map[string]*family
	overflow *family
	before   []func()
}

// BeforeWrite registers fn to run before every Write, to refresh gauges
// that are read from elsewhere (upstream health, key set age).
func (r *Registry) BeforeWrite(fn func()) {
	r.mu.Lock()
	r.before = append(r.before, fn)
	r.mu.Unlock()
}

// NewRegistry returns an empty registry with the overflow counter.
func NewRegistry() *Registry {
	r := &Registry{metrics: map[string]*family{}}
	r.overflow = r.register("pquantproxy_metrics_label_overflow_total", "Label values folded into \"other\" because a metric reached its series cap.", counterKind, []string{"metric"}, nil, 10000)
	return r
}

// Opt changes a metric's settings.
type Opt func(*family)

// MaxSeries sets the series cap of a metric.
func MaxSeries(n int) Opt { return func(f *family) { f.max = n } }

// Buckets sets histogram bucket upper bounds (sorted ascending).
func Buckets(b ...float64) Opt { return func(f *family) { f.buckets = b } }

type family struct {
	name, help string
	kind       kind
	labels     []string
	buckets    []float64
	max        int
	reg        *Registry

	mu     sync.RWMutex
	series map[string]*series
}

type series struct {
	values []string
	bits   atomic.Uint64 // counter or gauge value as float64 bits
	// histogram
	hmu    sync.Mutex
	counts []uint64
	sum    float64
	count  uint64
}

func (r *Registry) register(name, help string, k kind, labels []string, opts []Opt, maxSeries int) *family {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, dup := r.metrics[name]; dup {
		panic("metrics: " + name + " registered twice")
	}
	f := &family{name: name, help: help, kind: k, labels: labels, max: maxSeries, reg: r, series: map[string]*series{}}
	if k == histogramKind {
		f.buckets = DefaultBuckets
	}
	for _, o := range opts {
		o(f)
	}
	r.metrics[name] = f
	return f
}

// Counter is a value that only goes up.
type Counter struct{ f *family }

// Gauge is a value that goes up and down.
type Gauge struct{ f *family }

// Histogram counts observations in buckets.
type Histogram struct{ f *family }

// NewCounter registers a counter.
func (r *Registry) NewCounter(name, help string, labels []string, opts ...Opt) *Counter {
	return &Counter{r.register(name, help, counterKind, labels, opts, DefaultMaxSeries)}
}

// NewGauge registers a gauge.
func (r *Registry) NewGauge(name, help string, labels []string, opts ...Opt) *Gauge {
	return &Gauge{r.register(name, help, gaugeKind, labels, opts, DefaultMaxSeries)}
}

// NewHistogram registers a histogram.
func (r *Registry) NewHistogram(name, help string, labels []string, opts ...Opt) *Histogram {
	return &Histogram{r.register(name, help, histogramKind, labels, opts, DefaultMaxSeries)}
}

// Add increases the counter for the label values by v (v must be ≥ 0).
func (c *Counter) Add(v float64, values ...string) {
	if v < 0 || math.IsNaN(v) {
		return
	}
	addFloat(&c.f.get(values).bits, v)
}

// Inc adds one.
func (c *Counter) Inc(values ...string) { c.Add(1, values...) }

// Value returns the current value for the label values (for tests and
// status pages).
func (c *Counter) Value(values ...string) float64 { return c.f.value(values) }

// Set sets the gauge.
func (g *Gauge) Set(v float64, values ...string) {
	g.f.get(values).bits.Store(math.Float64bits(v))
}

// Add changes the gauge by v.
func (g *Gauge) Add(v float64, values ...string) { addFloat(&g.f.get(values).bits, v) }

// Value returns the current value.
func (g *Gauge) Value(values ...string) float64 { return g.f.value(values) }

// Reset removes every series, for gauges rebuilt from scratch on reload.
func (g *Gauge) Reset() {
	g.f.mu.Lock()
	g.f.series = map[string]*series{}
	g.f.mu.Unlock()
}

// Observe records one observation.
func (h *Histogram) Observe(v float64, values ...string) {
	s := h.f.get(values)
	s.hmu.Lock()
	defer s.hmu.Unlock()
	if s.counts == nil {
		s.counts = make([]uint64, len(h.f.buckets))
	}
	for i, b := range h.f.buckets {
		if v <= b {
			s.counts[i]++
		}
	}
	s.sum += v
	s.count++
}

// Count returns how many observations were recorded.
func (h *Histogram) Count(values ...string) uint64 {
	s := h.f.get(values)
	s.hmu.Lock()
	defer s.hmu.Unlock()
	return s.count
}

func addFloat(b *atomic.Uint64, v float64) {
	for {
		old := b.Load()
		if b.CompareAndSwap(old, math.Float64bits(math.Float64frombits(old)+v)) {
			return
		}
	}
}

func (f *family) value(values []string) float64 {
	return math.Float64frombits(f.get(values).bits.Load())
}

func (f *family) get(values []string) *series {
	if len(values) != len(f.labels) {
		panic(fmt.Sprintf("metrics: %s takes %d label values, got %d", f.name, len(f.labels), len(values)))
	}
	key := strings.Join(values, "\xff")
	f.mu.RLock()
	s, ok := f.series[key]
	f.mu.RUnlock()
	if ok {
		return s
	}
	f.mu.Lock()
	if s, ok = f.series[key]; ok {
		f.mu.Unlock()
		return s
	}
	if len(f.series) >= f.max {
		// Fold every label value that is not already in an existing
		// series position into "other". Keeping the label set fixed
		// keeps the output valid.
		folded := make([]string, len(values))
		for i := range folded {
			folded[i] = Other
		}
		okey := strings.Join(folded, "\xff")
		s, ok = f.series[okey]
		if !ok {
			s = &series{values: folded}
			f.series[okey] = s // the one series allowed past the cap
		}
		f.mu.Unlock()
		if f != f.reg.overflow {
			addFloat(&f.reg.overflow.get([]string{f.name}).bits, 1)
		}
		return s
	}
	s = &series{values: append([]string(nil), values...)}
	f.series[key] = s
	f.mu.Unlock()
	return s
}

// Write writes every metric in the Prometheus text format, sorted by name
// and label values so the output is stable.
func (r *Registry) Write(w io.Writer) error {
	r.mu.Lock()
	before := append([]func(){}, r.before...)
	r.mu.Unlock()
	for _, fn := range before {
		fn()
	}
	r.mu.Lock()
	names := make([]string, 0, len(r.metrics))
	for n := range r.metrics {
		names = append(names, n)
	}
	r.mu.Unlock()
	sort.Strings(names)
	var b strings.Builder
	for _, n := range names {
		r.mu.Lock()
		f := r.metrics[n]
		r.mu.Unlock()
		f.write(&b)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func (f *family) write(b *strings.Builder) {
	f.mu.RLock()
	all := make([]*series, 0, len(f.series))
	for _, s := range f.series {
		all = append(all, s)
	}
	f.mu.RUnlock()
	if len(all) == 0 && len(f.labels) > 0 {
		// Write HELP and TYPE anyway, so dashboards find the metric.
		fmt.Fprintf(b, "# HELP %s %s\n# TYPE %s %s\n", f.name, escapeHelp(f.help), f.name, f.kind)
		return
	}
	if len(all) == 0 {
		all = append(all, f.get(nil))
	}
	sort.Slice(all, func(i, j int) bool { return strings.Join(all[i].values, "\xff") < strings.Join(all[j].values, "\xff") })
	fmt.Fprintf(b, "# HELP %s %s\n# TYPE %s %s\n", f.name, escapeHelp(f.help), f.name, f.kind)
	for _, s := range all {
		switch f.kind {
		case counterKind, gaugeKind:
			fmt.Fprintf(b, "%s%s %s\n", f.name, labelString(f.labels, s.values, "", ""), formatFloat(math.Float64frombits(s.bits.Load())))
		case histogramKind:
			s.hmu.Lock()
			counts := append([]uint64(nil), s.counts...)
			sum, count := s.sum, s.count
			s.hmu.Unlock()
			if counts == nil {
				counts = make([]uint64, len(f.buckets))
			}
			for i, ub := range f.buckets {
				fmt.Fprintf(b, "%s_bucket%s %d\n", f.name, labelString(f.labels, s.values, "le", formatFloat(ub)), counts[i])
			}
			fmt.Fprintf(b, "%s_bucket%s %d\n", f.name, labelString(f.labels, s.values, "le", "+Inf"), count)
			fmt.Fprintf(b, "%s_sum%s %s\n", f.name, labelString(f.labels, s.values, "", ""), formatFloat(sum))
			fmt.Fprintf(b, "%s_count%s %d\n", f.name, labelString(f.labels, s.values, "", ""), count)
		}
	}
}

func labelString(names, values []string, extraName, extraValue string) string {
	if len(names) == 0 && extraName == "" {
		return ""
	}
	var b strings.Builder
	b.WriteByte('{')
	for i, n := range names {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(n)
		b.WriteString(`="`)
		b.WriteString(escapeValue(values[i]))
		b.WriteByte('"')
	}
	if extraName != "" {
		if len(names) > 0 {
			b.WriteByte(',')
		}
		b.WriteString(extraName)
		b.WriteString(`="`)
		b.WriteString(extraValue)
		b.WriteByte('"')
	}
	b.WriteByte('}')
	return b.String()
}

var (
	valueEscaper = strings.NewReplacer(`\`, `\\`, "\n", `\n`, `"`, `\"`)
	helpEscaper  = strings.NewReplacer(`\`, `\\`, "\n", `\n`)
)

func escapeValue(s string) string { return valueEscaper.Replace(s) }
func escapeHelp(s string) string  { return helpEscaper.Replace(s) }

func formatFloat(v float64) string {
	switch {
	case math.IsInf(v, 1):
		return "+Inf"
	case math.IsInf(v, -1):
		return "-Inf"
	case math.IsNaN(v):
		return "NaN"
	}
	return strconv.FormatFloat(v, 'g', -1, 64)
}

// Desc describes one registered metric.
type Desc struct {
	Name, Help, Type string
	Labels           []string
	MaxSeries        int
}

// Describe lists every registered metric, sorted by name.
func (r *Registry) Describe() []Desc {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Desc, 0, len(r.metrics))
	for _, f := range r.metrics {
		out = append(out, Desc{Name: f.name, Help: f.help, Type: f.kind.String(), Labels: f.labels, MaxSeries: f.max})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Handler serves the registry at /metrics.
func (r *Registry) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_ = r.Write(w)
	})
}
