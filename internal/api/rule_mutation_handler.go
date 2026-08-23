package api

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/example/network-policy-rule-engine/internal/model"
	"github.com/example/network-policy-rule-engine/internal/service"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// updateRuleRequest is the body for fully replacing a rule (PUT).
type updateRuleRequest struct {
	SourceCIDR string         `json:"source_cidr"`
	DestCIDR   string         `json:"dest_cidr"`
	Protocol   model.Protocol `json:"protocol"`
	PortStart  int            `json:"port_start"`
	PortEnd    int            `json:"port_end"`
	Action     model.Action   `json:"action"`
	Priority   int            `json:"priority"`
	Status     model.Status   `json:"status"`
	Operator   string         `json:"operator"`
}

// update handles PUT /v1/rules/{id}.
func (h *ruleHandler) update(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "INVALID_ID", "invalid rule id")
		return
	}
	var req updateRuleRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "malformed request body")
		return
	}
	if req.Status == "" {
		req.Status = model.StatusActive
	}
	updated, err := h.svc.UpdateRule(r.Context(), service.UpdateRuleInput{
		ID:         id,
		SourceCIDR: req.SourceCIDR,
		DestCIDR:   req.DestCIDR,
		Protocol:   req.Protocol,
		PortStart:  req.PortStart,
		PortEnd:    req.PortEnd,
		Action:     req.Action,
		Priority:   req.Priority,
		Status:     req.Status,
		Operator:   req.Operator,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, r, http.StatusNotFound, "RULE_NOT_FOUND", "rule not found")
			return
		}
		status, code, msg := mapServiceError(err)
		writeError(w, r, status, code, msg)
		return
	}
	writeJSON(w, http.StatusOK, toRuleResponse(updated))
}

// delete handles DELETE /v1/rules/{id}.
func (h *ruleHandler) delete(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "INVALID_ID", "invalid rule id")
		return
	}
	var req struct {
		Operator string `json:"operator"`
	}
	// Operator is optional; decode if a body is present.
	if r.ContentLength > 0 {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "malformed request body")
			return
		}
	}
	if err := h.svc.DeleteRule(r.Context(), id, req.Operator); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, r, http.StatusNotFound, "RULE_NOT_FOUND", "rule not found")
			return
		}
		writeError(w, r, http.StatusInternalServerError, "INTERNAL", err.Error())
		return
	}
	writeJSON(w, http.StatusNoContent, nil)
}
