package api

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/example/network-policy-rule-engine/internal/service"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// rollbackRequest identifies a version snapshot to restore.
type rollbackRequest struct {
	VersionID string `json:"version_id"`
	Operator  string `json:"operator"`
}

// rollback handles POST /v1/rules/{id}/rollback.
func (h *ruleHandler) rollback(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "INVALID_ID", "invalid rule id")
		return
	}
	var req rollbackRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "malformed request body")
		return
	}
	versionID, err := uuid.Parse(req.VersionID)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "INVALID_VERSION_ID", "invalid version id")
		return
	}
	restored, err := h.svc.Rollback(r.Context(), service.RollbackInput{
		RuleID:    id,
		VersionID: versionID,
		Operator:  req.Operator,
	})
	if err != nil {
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			writeError(w, r, http.StatusNotFound, "VERSION_NOT_FOUND", "version snapshot not found")
		case errors.Is(err, service.ErrNoMatchingVersion):
			writeError(w, r, http.StatusUnprocessableEntity, "VERSION_MISMATCH", "version does not belong to this rule")
		default:
			status, code, msg := mapServiceError(err)
			writeError(w, r, status, code, msg)
		}
		return
	}
	writeJSON(w, http.StatusOK, toRuleResponse(restored))
}
