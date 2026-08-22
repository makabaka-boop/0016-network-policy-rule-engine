package repository

import (
	"context"

	"github.com/example/network-policy-rule-engine/internal/model"
	"github.com/google/uuid"
)

// GetRuleVersion returns a single rule version snapshot by its id, or
// pgx.ErrNoRows when absent.
func (s *Store) GetRuleVersion(ctx context.Context, versionID uuid.UUID) (*model.RuleVersion, error) {
	row := s.pool.QueryRow(ctx, `
		SELECT id, rule_id, change_type, before_json, after_json, operator, created_at
		FROM rule_versions WHERE id=$1`, versionID)
	var v model.RuleVersion
	if err := row.Scan(&v.ID, &v.RuleID, &v.ChangeType, &v.BeforeJSON, &v.AfterJSON, &v.Operator, &v.CreatedAt); err != nil {
		return nil, err
	}
	return &v, nil
}
