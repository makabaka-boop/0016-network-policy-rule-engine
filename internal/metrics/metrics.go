// Package metrics provides a small, dependency-free implementation of a
// Prometheus-style metrics registry. It tracks request counters (with labels),
// in-flight gauges and latency observations, and renders the Prometheus text
// exposition format consumed by Prometheus scrapers.
package metrics

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// Registry holds all instrumented metrics for the service.
type Registry struct {
	mu       sync.Mutex
	counters map[string]*counterVec
	gauges   map[string]int64
	hist     map[string]*histogram
}

type counterVec struct {
	help   string
	labels []string
	values map[string]float64
}

type histogram struct {
	help    string
	buckets []float64
	counts  []uint64
	sum     float64
	obs     uint64
}

// New creates an empty metrics registry.
func New() *Registry {
	return &Registry{
		counters: map[string]*counterVec{},
		gauges:   map[string]int64{},
		hist:     map[string]*histogram{},
	}
}

// RegisterCounterVec declares a labelled counter.
func (r *Registry) RegisterCounterVec(name, help string, labels []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.counters[name] = &counterVec{help: help, labels: labels, values: map[string]float64{}}
}

// RegisterGauge declares a gauge.
func (r *Registry) RegisterGauge(name, help string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	_ = help
	r.gauges[name] = 0
}

// RegisterHistogram declares a histogram with fixed upper bounds (seconds).
func (r *Registry) RegisterHistogram(name, help string, buckets []float64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.hist[name] = &histogram{help: help, buckets: buckets, counts: make([]uint64, len(buckets))}
}

// Inc increments a labelled counter by one.
func (r *Registry) Inc(name string, labelValues ...string) {
	r.Add(name, 1, labelValues...)
}

// Add increments a labelled counter by delta.
func (r *Registry) Add(name string, delta float64, labelValues ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	c, ok := r.counters[name]
	if !ok {
		return
	}
	key := labelKey(c.labels, labelValues)
	c.values[key] += delta
}

// SetGauge sets a gauge to the given value.
func (r *Registry) SetGauge(name string, value int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.gauges[name] = value
}

// Inflight returns the current value of the in-flight gauge, used by
// middleware to increment/decrement around a request.
func (r *Registry) Inflight() int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.gauges["http_inflight_requests"]
}

// Observe records a latency observation in seconds into a histogram.
func (r *Registry) Observe(name string, seconds float64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	h, ok := r.hist[name]
	if !ok {
		return
	}
	h.obs++
	h.sum += seconds
	for i, b := range h.buckets {
		if seconds <= b {
			h.counts[i]++
		}
	}
}

// Render produces the Prometheus text exposition format for all metrics.
func (r *Registry) Render() string {
	r.mu.Lock()
	defer r.mu.Unlock()

	var b strings.Builder
	// Headers (TYPE/HELP) then samples, sorted by name for determinism.
	names := sortedKeys(r.counters, r.gauges, r.hist)
	for _, name := range names {
		if c, ok := r.counters[name]; ok {
			fmt.Fprintf(&b, "# HELP %s %s\n", name, c.help)
			fmt.Fprintf(&b, "# TYPE %s counter\n", name)
			keys := make([]string, 0, len(c.values))
			for k := range c.values {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				fmt.Fprintf(&b, "%s%s %g\n", name, suffixLabel(k, c.labels), c.values[k])
			}
		}
		if g, ok := r.gauges[name]; ok {
			fmt.Fprintf(&b, "# TYPE %s gauge\n", name)
			fmt.Fprintf(&b, "%s %d\n", name, g)
		}
		if h, ok := r.hist[name]; ok {
			fmt.Fprintf(&b, "# HELP %s %s\n", name, h.help)
			fmt.Fprintf(&b, "# TYPE %s histogram\n", name)
			cum := uint64(0)
			for i, bucket := range h.buckets {
				cum += h.counts[i]
				fmt.Fprintf(&b, "%s_bucket{le=\"%g\"} %d\n", name, bucket, cum)
			}
			fmt.Fprintf(&b, "%s_bucket{le=\"+Inf\"} %d\n", name, h.obs)
			fmt.Fprintf(&b, "%s_sum %g\n", name, h.sum)
			fmt.Fprintf(&b, "%s_count %d\n", name, h.obs)
		}
	}
	return b.String()
}

func sortedKeys(counters map[string]*counterVec, gauges map[string]int64, hist map[string]*histogram) []string {
	set := map[string]bool{}
	for k := range counters {
		set[k] = true
	}
	for k := range gauges {
		set[k] = true
	}
	for k := range hist {
		set[k] = true
	}
	keys := make([]string, 0, len(set))
	for k := range set {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func labelKey(labels []string, values []string) string {
	if len(labels) == 0 {
		return ""
	}
	parts := make([]string, len(labels))
	for i, l := range labels {
		if i < len(values) {
			parts[i] = l + "=" + values[i]
		} else {
			parts[i] = l + "="
		}
	}
	return strings.Join(parts, "\x00")
}

func suffixLabel(key string, labels []string) string {
	if key == "" {
		return ""
	}
	kv := strings.Split(key, "\x00")
	parts := make([]string, 0, len(kv))
	for _, p := range kv {
		eq := strings.IndexByte(p, '=')
		if eq < 0 {
			continue
		}
		parts = append(parts, fmt.Sprintf(`%s=%q`, p[:eq], p[eq+1:]))
	}
	_ = labels
	if len(parts) == 0 {
		return ""
	}
	return "{" + strings.Join(parts, ",") + "}"
}

// StartTimer is a convenience wrapper around Observe.
func (r *Registry) StartTimer(name string) func() {
	start := time.Now()
	return func() {
		r.Observe(name, time.Since(start).Seconds())
	}
}
