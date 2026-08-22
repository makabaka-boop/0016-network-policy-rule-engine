package service

import (
	"context"
	"fmt"

	"github.com/example/network-policy-rule-engine/internal/engine"
	"github.com/example/network-policy-rule-engine/internal/model"
	"github.com/example/network-policy-rule-engine/internal/repository"
	"github.com/google/uuid"
)

// EvaluationService runs traffic flows through the matching engine and
// persists the resulting decisions.
type EvaluationService struct {
	store *repository.Store
}

// NewEvaluationService constructs an EvaluationService.
func NewEvaluationService(store *repository.Store) *EvaluationService {
	return &EvaluationService{store: store}
}

// EvaluateInput is the validated flow evaluation payload.
type EvaluateInput struct {
	SourceIP   string
	DestIP     string
	Protocol   model.Protocol
	SourcePort int
	DestPort   int
}

// EvaluateResult is the API-facing result of a flow evaluation.
type EvaluateResult struct {
	Decision         model.Action `json:"decision"`
	MatchedRuleID    *uuid.UUID   `json:"matched_rule_id,omitempty"`
	MatchReason      string       `json:"match_reason"`
	DefaultDenied    bool         `json:"default_denied,omitempty"`
	ConflictDetected bool         `json:"conflict_detected"`
}

// Evaluate loads active rules, runs the engine, records the decision and
// returns the result. A nil matched rule means default deny.
func (s *EvaluationService) Evaluate(ctx context.Context, in EvaluateInput) (*EvaluateResult, error) {
	rows, err := s.store.ListRules(ctx)
	if err != nil {
		return nil, err
	}
	candidates := make([]engine.Candidate, 0, len(rows))
	for _, r := range rows {
		candidates = append(candidates, engine.Candidate{
			ID: r.ID.String(),
			Rule: engine.RuleInput{
				SourceCIDR: r.SourceCIDR,
				DestCIDR:   r.DestCIDR,
				Protocol:   r.Protocol,
				PortStart:  r.PortStart,
				PortEnd:    r.PortEnd,
				Action:     r.Action,
				Priority:   r.Priority,
			},
		})
	}

	decision, matched, conflict, err := engine.Evaluate(engine.FlowInput{
		SourceIP:   in.SourceIP,
		DestIP:     in.DestIP,
		Protocol:   in.Protocol,
		SourcePort: in.SourcePort,
		DestPort:   in.DestPort,
	}, candidates)
	if err != nil {
		return nil, err
	}

	result := &EvaluateResult{
		Decision:         decision,
		ConflictDetected: conflict,
	}
	if matched != nil {
		rid, err := uuid.Parse(matched.RuleID)
		if err != nil {
			return nil, err
		}
		result.MatchedRuleID = &rid
		result.MatchReason = MatchReasonFor(matched)
	} else {
		result.DefaultDenied = true
		result.MatchReason = "default_deny_no_matching_rule"
	}

	// Persist the decision for auditability.
	var mr *uuid.UUID
	if result.MatchedRuleID != nil {
		mr = result.MatchedRuleID
	}
	eval := model.FlowEvaluation{
		ID:            uuid.New(),
		SourceIP:      in.SourceIP,
		DestIP:        in.DestIP,
		Protocol:      in.Protocol,
		SourcePort:    in.SourcePort,
		DestPort:      in.DestPort,
		Decision:      result.Decision,
		MatchedRuleID: mr,
		MatchReason:   result.MatchReason,
	}
	if err := s.store.InsertFlowEvaluation(ctx, eval); err != nil {
		return nil, fmt.Errorf("persist evaluation: %w", err)
	}

	return result, nil
}

// ListEvaluations returns paginated decision history.
func (s *EvaluationService) ListEvaluations(ctx context.Context, sourceIP, decision string, limit, offset int) ([]model.FlowEvaluation, error) {
	return s.store.ListFlowEvaluations(ctx, sourceIP, decision, limit, offset)
}
