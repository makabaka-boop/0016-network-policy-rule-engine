package repository

import (
	"context"

	"github.com/example/network-policy-rule-engine/internal/model"
)

// RuleFilter holds optional query filters for listing rules.
type RuleFilter struct {
	SourceCIDR string
	DestCIDR   string
	Protocol   model.Protocol
	Action     model.Action
	Priority   int
}

// RulePage is a paginated subset of rules together with the total count.
type RulePage struct {
	Items []RuleRow `json:"items"`
	Total int       `json:"total"`
}

// whereClause builds the WHERE fragment and appends its arguments to args,
// returning the updated arg counter. It is shared by the count and list
// queries so both apply identical filters.
func whereClause(f RuleFilter, args *[]any, argi int) (string, int) {
	query := ` WHERE 1=1`
	if f.SourceCIDR != "" {
		query += ` AND source_cidr=$` + itoa(argi)
		*args = append(*args, f.SourceCIDR)
		argi++
	}
	if f.DestCIDR != "" {
		query += ` AND dest_cidr=$` + itoa(argi)
		*args = append(*args, f.DestCIDR)
		argi++
	}
	if f.Protocol != "" {
		query += ` AND protocol=$` + itoa(argi)
		*args = append(*args, f.Protocol)
		argi++
	}
	if f.Action != "" {
		query += ` AND action=$` + itoa(argi)
		*args = append(*args, f.Action)
		argi++
	}
	if f.Priority != 0 {
		query += ` AND priority=$` + itoa(argi)
		*args = append(*args, f.Priority)
		argi++
	}
	return query, argi
}

// ListRulesFiltered returns rules matching filter, paginated by size/offset,
// together with the total matching count.
func (s *Store) ListRulesFiltered(ctx context.Context, f RuleFilter, size, offset int) (RulePage, error) {
	if size <= 0 || size > 500 {
		size = 50
	}
	if offset < 0 {
		offset = 0
	}

	var countArgs []any
	where, _ := whereClause(f, &countArgs, 1)
	var total int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM rules`+where, countArgs...).Scan(&total); err != nil {
		return RulePage{}, err
	}

	var args []any
	where, argi := whereClause(f, &args, 1)
	query := `SELECT id, source_cidr, dest_cidr, protocol, port_start, port_end, action, priority, status FROM rules` +
		where +
		` ORDER BY priority ASC LIMIT $` + itoa(argi) + ` OFFSET $` + itoa(argi+1)
	args = append(args, size, offset)

	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return RulePage{}, err
	}
	defer rows.Close()

	items := []RuleRow{}
	for rows.Next() {
		r, err := scanRule(rows)
		if err != nil {
			return RulePage{}, err
		}
		items = append(items, *r)
	}
	return RulePage{Items: items, Total: total}, rows.Err()
}

// ListAllRules returns every rule regardless of status, ordered by priority.
// It is used by the import preview service, which must consider disabled
// rules when previewing draft conflicts. (Disabled rules do not participate
// in live evaluation or conflict detection.)
func (s *Store) ListAllRules(ctx context.Context) ([]RuleRow, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, source_cidr, dest_cidr, protocol, port_start, port_end, action, priority, status
		FROM rules ORDER BY priority ASC`)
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
