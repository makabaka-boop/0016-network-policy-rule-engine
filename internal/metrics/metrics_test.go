package metrics

import (
	"strings"
	"testing"
)

func TestRegistryRender(t *testing.T) {
	r := New()
	r.RegisterCounterVec("http_requests_total", "Total HTTP requests.", []string{"method", "path", "status"})
	r.RegisterGauge("http_inflight_requests", "Inflight requests.")
	r.RegisterHistogram("http_request_duration_seconds", "Latency.", []float64{0.1, 0.5, 1})

	r.Inc("http_requests_total", "GET", "/v1/rules", "200")
	r.Inc("http_requests_total", "GET", "/v1/rules", "200")
	r.SetGauge("http_inflight_requests", 3)
	r.Observe("http_request_duration_seconds", 0.2)
	r.Observe("http_request_duration_seconds", 2.0)

	out := r.Render()
	for _, want := range []string{
		"# TYPE http_requests_total counter",
		"http_requests_total",
		"# TYPE http_inflight_requests gauge",
		"http_inflight_requests 3",
		"# TYPE http_request_duration_seconds histogram",
		"http_request_duration_seconds_sum",
		"http_request_duration_seconds_count 2",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected output to contain %q, got:\n%s", want, out)
		}
	}
}
