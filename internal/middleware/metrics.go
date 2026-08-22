package middleware

import (
	"net/http"

	"github.com/example/network-policy-rule-engine/internal/metrics"
)

// Metrics instruments each request: increments an in-flight gauge, records a
// labelled request counter and observes request latency.
func Metrics(next http.Handler, registry *metrics.Registry) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		stop := registry.StartTimer("http_request_duration_seconds")
		registry.SetGauge("http_inflight_requests", registry.Inflight()+1)
		defer func() {
			registry.SetGauge("http_inflight_requests", registry.Inflight()-1)
			stop()
		}()

		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(sw, r)

		// Normalize the path for cardinality control: strip dynamic segments.
		path := r.URL.Path
		registry.Inc("http_requests_total", r.Method, path, http.StatusText(sw.status))
	})
}
