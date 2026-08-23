package api

import (
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/example/network-policy-rule-engine/internal/model"
	"github.com/example/network-policy-rule-engine/internal/service"
)

type evaluationHandler struct {
	svc *service.EvaluationService
}

type evaluateRequest struct {
	SourceIP   string         `json:"source_ip"`
	DestIP     string         `json:"dest_ip"`
	Protocol   model.Protocol `json:"protocol"`
	SourcePort int            `json:"source_port"`
	DestPort   int            `json:"dest_port"`
}

func (h *evaluationHandler) evaluate(w http.ResponseWriter, r *http.Request) {
	var req evaluateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "malformed request body")
		return
	}
	res, err := h.svc.Evaluate(r.Context(), service.EvaluateInput{
		SourceIP:   req.SourceIP,
		DestIP:     req.DestIP,
		Protocol:   req.Protocol,
		SourcePort: req.SourcePort,
		DestPort:   req.DestPort,
	})
	if err != nil {
		status, code, msg := mapServiceError(err)
		writeError(w, r, status, code, msg)
		return
	}
	if res.DefaultDenied {
		writeJSON(w, http.StatusUnprocessableEntity, res)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (h *evaluationHandler) list(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := parsePositiveInt(q.Get("limit"), 50)
	offset := parsePositiveInt(q.Get("offset"), 0)

	evals, err := h.svc.ListEvaluations(r.Context(), q.Get("source_ip"), q.Get("decision"), limit, offset)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "INTERNAL", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": evals, "total": len(evals)})
}

func parsePositiveInt(s string, fallback int) int {
	if s == "" {
		return fallback
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		return fallback
	}
	return n
}
