package api

import (
	"encoding/json"
	"net/http"

	"github.com/example/network-policy-rule-engine/internal/service"
)

// batchEvaluateHandler exposes batch flow evaluation.
type batchEvaluateHandler struct {
	svc *service.BatchEvaluationService
}

// batchEvaluateRequest is a list of flow descriptions.
type batchEvaluateRequest struct {
	Flows []evaluateRequest `json:"flows"`
}

// evaluate handles POST /v1/evaluate/batch.
func (h *batchEvaluateHandler) evaluate(w http.ResponseWriter, r *http.Request) {
	var req batchEvaluateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "malformed request body")
		return
	}
	flows := make([]service.EvaluateInput, 0, len(req.Flows))
	for _, f := range req.Flows {
		flows = append(flows, service.EvaluateInput{
			SourceIP:   f.SourceIP,
			DestIP:     f.DestIP,
			Protocol:   f.Protocol,
			SourcePort: f.SourcePort,
			DestPort:   f.DestPort,
		})
	}
	res, err := h.svc.Evaluate(r.Context(), service.BatchEvaluateInput{Flows: flows})
	if err != nil {
		status, code, msg := mapServiceError(err)
		writeError(w, r, status, code, msg)
		return
	}
	writeJSON(w, http.StatusOK, res)
}
