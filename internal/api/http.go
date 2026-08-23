package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/example/network-policy-rule-engine/internal/engine"
	"github.com/example/network-policy-rule-engine/internal/middleware"
	"github.com/example/network-policy-rule-engine/internal/service"
)

// ErrorResponse is the canonical error envelope.
type ErrorResponse struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	RequestID string `json:"request_id"`
}

type errorBody struct {
	Error ErrorResponse `json:"error"`
}

// writeJSON writes a JSON response with the given status code.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// writeError writes a canonical error response.
func writeError(w http.ResponseWriter, r *http.Request, status int, code, message string) {
	writeJSON(w, status, errorBody{
		Error: ErrorResponse{
			Code:      code,
			Message:   message,
			RequestID: middleware.RequestIDFrom(r.Context()),
		},
	})
}

// mapServiceError converts a service error into an HTTP status and code.
func mapServiceError(err error) (int, string, string) {
	var ve *engine.ValidationError
	switch {
	case errors.Is(err, service.ErrPriorityConflict):
		return http.StatusConflict, "PRIORITY_CONFLICT", "priority already in use"
	case errors.Is(err, service.ErrRuleNotFound):
		return http.StatusNotFound, "RULE_NOT_FOUND", "rule not found"
	case errors.As(err, &ve):
		return http.StatusBadRequest, ve.Code, ve.Message
	default:
		return http.StatusInternalServerError, "INTERNAL", err.Error()
	}
}

// Health reports the service and database status.
type healthHandler struct {
	ping func(ctx context.Context) error
}

func (h *healthHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if err := h.ping(r.Context()); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "degraded", "database": "disconnected"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "database": "connected"})
}
