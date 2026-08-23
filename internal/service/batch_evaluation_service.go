package service

import (
	"context"
	"fmt"

	"github.com/example/network-policy-rule-engine/internal/engine"
	"github.com/example/network-policy-rule-engine/internal/model"
	"github.com/example/network-policy-rule-engine/internal/repository"
	"github.com/google/uuid"
)

// BatchEvaluationService evaluates multiple flows against the current rule
// set in one request and persists all decisions atomically.
type BatchEvaluationService struct {
	store *repository.Store
}

// NewBatchEvaluationService constructs a BatchEvaluationService.
func NewBatchEvaluationService(store *repository.Store) *BatchEvaluationService {
	return &BatchEvaluationService{store: store}
}

// BatchEvaluateInput is a list of flows to evaluate together.
type BatchEvaluateInput struct {
	Flows []EvaluateInput `json:"flows"`
}

// FlowDecision is the per-flow outcome of a batch evaluation.
type FlowDecision struct {
	Index            int          `json:"index"`
	Decision         model.Action `json:"decision"`
	MatchedRuleID    *uuid.UUID   `json:"matched_rule_id,omitempty"`
	MatchReason      string       `json:"match_reason"`
	DefaultDenied    bool         `json:"default_denied,omitempty"`
	ConflictDetected bool         `json:"conflict_detected"`
}

// BatchEvaluateResult aggregates the per-flow decisions of one batch call.
type BatchEvaluateResult struct {
	Decisions []FlowDecision `json:"decisions"`
}

func candidateFromRow(r repository.RuleRow) engine.Candidate {
	return engine.Candidate{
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
	}
}

// Evaluate loads active rules once, evaluates every flow, and persists all
// decisions in a single transaction.
func (s *BatchEvaluationService) Evaluate(ctx context.Context, in BatchEvaluateInput) (*BatchEvaluateResult, error) {
	if len(in.Flows) == 0 {
		return nil, &engine.ValidationError{Code: "EMPTY_BATCH", Message: "flows must not be empty"}
	}

	rows, err := s.store.ListRules(ctx)
	if err != nil {
		return nil, err
	}
	candidates := make([]engine.Candidate, 0, len(rows))
	for _, r := range rows {
		candidates = append(candidates, candidateFromRow(r))
	}

	result := &BatchEvaluateResult{Decisions: make([]FlowDecision, 0, len(in.Flows))}
	evals := make([]model.FlowEvaluation, 0, len(in.Flows))

	for i, flow := range in.Flows {
		flowInput := engine.FlowInput{
			SourceIP:   flow.SourceIP,
			DestIP:     flow.DestIP,
			Protocol:   flow.Protocol,
			SourcePort: flow.SourcePort,
			DestPort:   flow.DestPort,
		}
		decision, matched, conflict, err := engine.Evaluate(flowInput, candidates)
		if err != nil {
			return nil, fmt.Errorf("evaluate flow %d: %w", i, err)
		}

		fd := FlowDecision{
			Index:            i,
			Decision:         decision,
			ConflictDetected: conflict,
		}
		// Each flow must own a distinct matched rule id pointer; reusing a single
		// loop-shared variable would alias every decision and persisted record to
		// the last matched rule's id.
		var matchedID *uuid.UUID
		if matched != nil {
			rid, err := uuid.Parse(matched.RuleID)
			if err != nil {
				return nil, err
			}
			matchedID = &rid
			fd.MatchedRuleID = matchedID
			fd.MatchReason = MatchReasonFor(matched)
		} else {
			fd.DefaultDenied = true
			fd.MatchReason = "default_deny_no_matching_rule"
		}
		result.Decisions = append(result.Decisions, fd)

		evaluation := model.FlowEvaluation{
			ID:          uuid.New(),
			SourceIP:    flow.SourceIP,
			DestIP:      flow.DestIP,
			Protocol:    flow.Protocol,
			SourcePort:  flow.SourcePort,
			DestPort:    flow.DestPort,
			Decision:    decision,
			MatchReason: fd.MatchReason,
		}
		evaluation.BindMatchedRuleID(matchedID)
		evals = append(evals, evaluation)
	}

	if err := s.store.InsertFlowEvaluationBatch(ctx, evals); err != nil {
		return nil, fmt.Errorf("persist batch evaluations: %w", err)
	}
	return result, nil
}
