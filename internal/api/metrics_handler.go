package api

import (
	"net/http"
	"strconv"

	"github.com/example/network-policy-rule-engine/internal/metrics"
)

// metricsHandler renders the Prometheus text exposition format.
type metricsHandler struct {
	registry *metrics.Registry
}

// ServeHTTP handles GET /metrics.
func (h *metricsHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body := h.registry.Render()
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	_, _ = w.Write([]byte(body))
}
