package repository

import (
	"context"

	"github.com/example/network-policy-rule-engine/internal/model"
	"github.com/jackc/pgx/v5"
)

// InsertFlowEvaluationBatch persists multiple evaluation decisions within a
// single transaction, used by the batch evaluation endpoint.
func (s *Store) InsertFlowEvaluationBatch(ctx context.Context, evals []model.FlowEvaluation) error {
	if len(evals) == 0 {
		return nil
	}
	return s.InTx(ctx, func(tx pgx.Tx) error {
		for i := range evals {
			evaluation := &evals[i]
			matchedRuleID := evaluation.MatchedRuleID
			args := []any{
				evaluation.ID, evaluation.SourceIP, evaluation.DestIP,
				evaluation.Protocol, evaluation.SourcePort, evaluation.DestPort,
				evaluation.Decision, matchedRuleID, evaluation.MatchReason,
				evaluation.EvaluatedAt,
			}
			_, err := tx.Exec(ctx, `
				INSERT INTO flow_evaluations (id, source_ip, dest_ip, protocol, source_port, dest_port, decision, matched_rule_id, match_reason, evaluated_at)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
				args...)
			if err != nil {
				return err
			}
		}
		return nil
	})
}
