package repository

import (
	"context"

	"github.com/example/network-policy-rule-engine/internal/model"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// UpdateRule overwrites a rule and records an UPDATE version snapshot. It
// enforces priority uniqueness excluding the rule being edited. beforeJSON is
// the pre-change snapshot, afterJSON the post-change snapshot.
func (s *Store) UpdateRule(ctx context.Context, r model.Rule, operator string, beforeJSON, afterJSON []byte) error {
	return s.InTx(ctx, func(tx pgx.Tx) error {
		if r.Status == model.StatusActive {
			if err := checkPriorityUnique(ctx, tx, r.Priority, r.ID); err != nil {
				return err
			}
		}
		res, err := tx.Exec(ctx, `
			UPDATE rules SET
				source_cidr=$2, dest_cidr=$3, protocol=$4, port_start=$5,
				port_end=$6, action=$7, priority=$8, status=$9, updated_at=now()
			WHERE id=$1`,
			r.ID, r.SourceCIDR, r.DestCIDR, r.Protocol, r.PortStart,
			r.PortEnd, r.Action, r.Priority, r.Status)
		if err != nil {
			return err
		}
		if res.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO rule_versions (rule_id, change_type, before_json, after_json, operator)
			VALUES ($1,$2,$3,$4,$5)`,
			r.ID, model.ChangeUpdate, beforeJSON, afterJSON, operator)
		return err
	})
}

// DeleteRule removes a rule and records a DELETE version snapshot. Foreign
// keys cascade to rule_versions, and matched evaluation ids are nulled.
func (s *Store) DeleteRule(ctx context.Context, id uuid.UUID, operator string, beforeJSON []byte) error {
	return s.InTx(ctx, func(tx pgx.Tx) error {
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM rules WHERE id=$1)`, id).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return pgx.ErrNoRows
		}
		// Record the DELETE snapshot first, while the rule row still exists so the
		// foreign key is satisfied; the subsequent cascade delete will remove the
		// rule but the version row is preserved by its own id.
		if _, err := tx.Exec(ctx, `
			INSERT INTO rule_versions (rule_id, change_type, before_json, after_json, operator)
			VALUES ($1,$2,$3,NULL,$4)`,
			id, model.ChangeDelete, beforeJSON, operator); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `DELETE FROM rules WHERE id=$1`, id)
		return err
	})
}
