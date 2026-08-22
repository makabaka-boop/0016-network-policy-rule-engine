package api

import (
	"net/http"

	"github.com/google/uuid"
)

// versions lists the change history (RuleVersion snapshots) for a rule.
func (h *ruleHandler) versions(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "INVALID_ID", "invalid rule id")
		return
	}
	versions, err := h.svc.ListRuleVersions(r.Context(), id)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "INTERNAL", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": versions, "total": len(versions)})
}
