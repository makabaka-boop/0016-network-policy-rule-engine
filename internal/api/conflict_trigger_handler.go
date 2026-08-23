package api

import (
	"net/http"

	"github.com/example/network-policy-rule-engine/internal/service"
)

// conflictTriggerHandler exposes manual full conflict detection via the
// background runner.
type conflictTriggerHandler struct {
	runner *service.ConflictTaskRunner
}

// trigger handles POST /v1/conflicts/run, running full detection synchronously.
func (h *conflictTriggerHandler) trigger(w http.ResponseWriter, r *http.Request) {
	h.runner.RunOnce(r.Context())
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "scheduled"})
}
