package api

import (
	"encoding/json"
	"net/http"

	"github.com/example/network-policy-rule-engine/internal/service"
	"github.com/google/uuid"
)

type conflictHandler struct {
	svc *service.ConflictService
}

type conflictCheckRequest struct {
	RuleIDs []string `json:"rule_ids"`
}

func (h *conflictHandler) check(w http.ResponseWriter, r *http.Request) {
	var req conflictCheckRequest
	if r.ContentLength > 0 {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "malformed request body")
			return
		}
	}
	var ids []uuid.UUID
	for _, s := range req.RuleIDs {
		id, err := uuid.Parse(s)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_ID", "invalid rule id: "+s)
			return
		}
		ids = append(ids, id)
	}
	res, err := h.svc.Check(r.Context(), service.CheckInput{RuleIDs: ids})
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "INTERNAL", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (h *conflictHandler) listReports(w http.ResponseWriter, r *http.Request) {
	reports, err := h.svc.ListReports(r.Context())
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "INTERNAL", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"reports": reports})
}
