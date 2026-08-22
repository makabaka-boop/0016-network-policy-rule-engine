package api

import (
	"encoding/json"
	"net/http"

	"github.com/example/network-policy-rule-engine/internal/service"
)

// importHandler exposes batch import simulation.
type importHandler struct {
	svc *service.ImportService
}

// importRequest is a batch of candidate rules to preview.
type importRequest struct {
	Rules []service.ImportRule `json:"rules"`
}

// simulate handles POST /v1/rules/import (dry-run, never persists).
func (h *importHandler) simulate(w http.ResponseWriter, r *http.Request) {
	var req importRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "malformed request body")
		return
	}
	if len(req.Rules) == 0 {
		writeError(w, r, http.StatusBadRequest, "EMPTY_BATCH", "rules must not be empty")
		return
	}
	preview, err := h.svc.Preview(r.Context(), req.Rules)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "INTERNAL", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, preview)
}
