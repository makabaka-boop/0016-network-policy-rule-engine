package repository

import (
	"context"
	"errors"
	"strconv"

	"github.com/example/network-policy-rule-engine/internal/model"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ErrPriorityConflict indicates a duplicate priority among active rules.
var ErrPriorityConflict = errors.New("priority conflict")

// RuleRow is the database projection of a rule.
type RuleRow struct {
	ID         uuid.UUID
	SourceCIDR string
	DestCIDR   string
	Protocol   model.Protocol
	PortStart  int
	PortEnd    int
	Action     model.Action
	Priority   int
	Status     model.Status
}

// CreateRule inserts a rule and its CREATE version snapshot atomically.
func (s *Store) CreateRule(ctx context.Context, r model.Rule, operator string, afterJSON []byte) error {
	return s.InTx(ctx, func(tx pgx.Tx) error {
		if err := checkPriorityUnique(ctx, tx, r.Priority, uuid.Nil); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `
			INSERT INTO rules (id, source_cidr, dest_cidr, protocol, port_start, port_end, action, priority, status)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
			r.ID, r.SourceCIDR, r.DestCIDR, r.Protocol, r.PortStart, r.PortEnd, r.Action, r.Priority, r.Status)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO rule_versions (rule_id, change_type, before_json, after_json, operator)
			VALUES ($1,$2,NULL,$3,$4)`,
			r.ID, model.ChangeCreate, afterJSON, operator)
		return err
	})
}

func checkPriorityUnique(ctx context.Context, tx pgx.Tx, priority int, excludeID uuid.UUID) error {
	var exists bool
	err := tx.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM rules WHERE priority=$1 AND status='ACTIVE' AND id<>$2
		)`, priority, excludeID).Scan(&exists)
	if err != nil {
		return err
	}
	if exists {
		return ErrPriorityConflict
	}
	return nil
}

// GetRule returns a rule by id or pgx.ErrNoRows.
func (s *Store) GetRule(ctx context.Context, id uuid.UUID) (*RuleRow, error) {
	row := s.pool.QueryRow(ctx, `
		SELECT id, source_cidr, dest_cidr, protocol, port_start, port_end, action, priority, status
		FROM rules WHERE id=$1`, id)
	return scanRule(row)
}

// ListRules returns all active rules ordered by priority ascending.
func (s *Store) ListRules(ctx context.Context) ([]RuleRow, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, source_cidr, dest_cidr, protocol, port_start, port_end, action, priority, status
		FROM rules WHERE status='ACTIVE' ORDER BY priority ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RuleRow
	for rows.Next() {
		r, err := scanRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}

type scanner interface {
	Scan(dest ...any) error
}

func scanRule(row scanner) (*RuleRow, error) {
	var r RuleRow
	err := row.Scan(&r.ID, &r.SourceCIDR, &r.DestCIDR, &r.Protocol, &r.PortStart, &r.PortEnd, &r.Action, &r.Priority, &r.Status)
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// InsertConflictReport persists a conflict report.
func (s *Store) InsertConflictReport(ctx context.Context, r model.ConflictReport) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO conflict_reports (id, rule_a_id, rule_b_id, conflict_type, detail)
		VALUES ($1,$2,$3,$4,$5)`,
		r.ID, r.RuleAID, r.RuleBID, r.ConflictType, r.Detail)
	return err
}

// InsertFlowEvaluation persists a flow evaluation decision.
func (s *Store) InsertFlowEvaluation(ctx context.Context, e model.FlowEvaluation) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO flow_evaluations (id, source_ip, dest_ip, protocol, source_port, dest_port, decision, matched_rule_id, match_reason, evaluated_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
		e.ID, e.SourceIP, e.DestIP, e.Protocol, e.SourcePort, e.DestPort, e.Decision, e.MatchedRuleID, e.MatchReason, e.EvaluatedAt)
	return err
}

// ListFlowEvaluations returns evaluation records matching the filter, paginated.
func (s *Store) ListFlowEvaluations(ctx context.Context, sourceIP, decision string, limit, offset int) ([]model.FlowEvaluation, error) {
	query := `SELECT id, source_ip, dest_ip, protocol, source_port, dest_port, decision, matched_rule_id, match_reason, evaluated_at
		FROM flow_evaluations WHERE 1=1`
	args := []any{}
	argi := 1
	if sourceIP != "" {
		query += ` AND source_ip=$` + itoa(argi)
		args = append(args, sourceIP)
		argi++
	}
	if decision != "" {
		query += ` AND decision=$` + itoa(argi)
		args = append(args, decision)
		argi++
	}
	query += ` ORDER BY evaluated_at DESC LIMIT $` + itoa(argi) + ` OFFSET $` + itoa(argi+1)
	args = append(args, limit, offset)

	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.FlowEvaluation
	for rows.Next() {
		var e model.FlowEvaluation
		if err := rows.Scan(&e.ID, &e.SourceIP, &e.DestIP, &e.Protocol, &e.SourcePort, &e.DestPort, &e.Decision, &e.MatchedRuleID, &e.MatchReason, &e.EvaluatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// ListRuleVersions returns version snapshots for a rule.
func (s *Store) ListRuleVersions(ctx context.Context, ruleID uuid.UUID) ([]model.RuleVersion, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, rule_id, change_type, before_json, after_json, operator, created_at
		FROM rule_versions WHERE rule_id=$1 ORDER BY created_at ASC`, ruleID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.RuleVersion
	for rows.Next() {
		var v model.RuleVersion
		if err := rows.Scan(&v.ID, &v.RuleID, &v.ChangeType, &v.BeforeJSON, &v.AfterJSON, &v.Operator, &v.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// ListConflictReports returns stored conflict reports.
func (s *Store) ListConflictReports(ctx context.Context) ([]model.ConflictReport, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, rule_a_id, rule_b_id, conflict_type, detail, created_at
		FROM conflict_reports ORDER BY created_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.ConflictReport
	for rows.Next() {
		var c model.ConflictReport
		if err := rows.Scan(&c.ID, &c.RuleAID, &c.RuleBID, &c.ConflictType, &c.Detail, &c.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func itoa(n int) string {
	return strconv.Itoa(n)
}
