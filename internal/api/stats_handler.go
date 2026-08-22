package api

import (
	"net/http"

	"github.com/example/network-policy-rule-engine/internal/service"
)

// statsHandler exposes decision-history aggregation.
type statsHandler struct {
	svc *service.StatsService
}

// stats handles GET /v1/evaluations/stats.
func (h *statsHandler) stats(w http.ResponseWriter, r *http.Request) {
	st, err := h.svc.Stats(r.Context())
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "INTERNAL", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, st)
}
