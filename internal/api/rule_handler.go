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

type ruleHandler struct {
	svc *service.RuleService
}

type createRuleRequest struct {
	SourceCIDR string         `json:"source_cidr"`
	DestCIDR   string         `json:"dest_cidr"`
	Protocol   model.Protocol `json:"protocol"`
	PortStart  int            `json:"port_start"`
	PortEnd    int            `json:"port_end"`
	Action     model.Action   `json:"action"`
	Priority   int            `json:"priority"`
	Operator   string         `json:"operator"`
}

type ruleResponse struct {
	ID         string         `json:"id"`
	SourceCIDR string         `json:"source_cidr"`
	DestCIDR   string         `json:"dest_cidr"`
	Protocol   model.Protocol `json:"protocol"`
	PortStart  int            `json:"port_start"`
	PortEnd    int            `json:"port_end"`
	Action     model.Action   `json:"action"`
	Priority   int            `json:"priority"`
	Status     model.Status   `json:"status"`
}

func toRuleResponse(r *model.Rule) ruleResponse {
	return ruleResponse{
		ID:         r.ID.String(),
		SourceCIDR: r.SourceCIDR,
		DestCIDR:   r.DestCIDR,
		Protocol:   r.Protocol,
		PortStart:  r.PortStart,
		PortEnd:    r.PortEnd,
		Action:     r.Action,
		Priority:   r.Priority,
		Status:     r.Status,
	}
}

func (h *ruleHandler) create(w http.ResponseWriter, r *http.Request) {
	var req createRuleRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "malformed request body")
		return
	}
	created, err := h.svc.CreateRule(r.Context(), service.CreateRuleInput{
		SourceCIDR: req.SourceCIDR,
		DestCIDR:   req.DestCIDR,
		Protocol:   req.Protocol,
		PortStart:  req.PortStart,
		PortEnd:    req.PortEnd,
		Action:     req.Action,
		Priority:   req.Priority,
		Operator:   req.Operator,
	})
	if err != nil {
		status, code, msg := mapServiceError(err)
		writeError(w, r, status, code, msg)
		return
	}
	writeJSON(w, http.StatusCreated, toRuleResponse(created))
}

func (h *ruleHandler) list(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	size := parsePositiveInt(q.Get("size"), 50)
	offset := parsePositiveInt(q.Get("offset"), 0)

	priority := 0
	if p := q.Get("priority"); p != "" {
		priority = parsePositiveInt(p, 0)
	}

	page, err := h.svc.ListRulesFiltered(r.Context(), service.RuleListInput{
		SourceCIDR: q.Get("source_cidr"),
		DestCIDR:   q.Get("dest_cidr"),
		Protocol:   model.Protocol(q.Get("protocol")),
		Action:     model.Action(q.Get("action")),
		Priority:   priority,
		Size:       size,
		Offset:     offset,
	})
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "INTERNAL", err.Error())
		return
	}
	out := make([]ruleResponse, 0, len(page.Items))
	for _, rule := range page.Items {
		out = append(out, toRuleResponse(rule))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out, "total": page.Total})
}

func (h *ruleHandler) get(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "INVALID_ID", "invalid rule id")
		return
	}
	rule, err := h.svc.GetRule(r.Context(), id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, r, http.StatusNotFound, "RULE_NOT_FOUND", "rule not found")
			return
		}
		writeError(w, r, http.StatusInternalServerError, "INTERNAL", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, toRuleResponse(rule))
}
