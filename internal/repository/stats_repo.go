package repository

import (
	"context"

	"github.com/example/network-policy-rule-engine/internal/model"
)

// EvaluationStats returns aggregated decision history grouped by protocol,
// by action and by hour of evaluation. It also returns the overall total
// number of recorded evaluations.
func (s *Store) EvaluationStats(ctx context.Context) (model.EvaluationStats, error) {
	stats := model.EvaluationStats{
		ByProtocol: []model.EvaluationStat{},
		ByAction:   []model.EvaluationStat{},
		ByHour:     []model.EvaluationStat{},
	}

	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM flow_evaluations`).Scan(&stats.Total); err != nil {
		return stats, err
	}

	if err := s.groupRows(ctx, `SELECT protocol, count(*) FROM flow_evaluations GROUP BY protocol ORDER BY protocol`, &stats.ByProtocol); err != nil {
		return stats, err
	}
	if err := s.groupRows(ctx, `SELECT decision, count(*) FROM flow_evaluations GROUP BY decision ORDER BY decision`, &stats.ByAction); err != nil {
		return stats, err
	}
	if err := s.groupRows(ctx, `SELECT to_char(date_trunc('hour', evaluated_at), 'YYYY-MM-DD HH24:00'), count(*) FROM flow_evaluations GROUP BY 1 ORDER BY 1`, &stats.ByHour); err != nil {
		return stats, err
	}
	return stats, nil
}

func (s *Store) groupRows(ctx context.Context, query string, out *[]model.EvaluationStat) error {
	rows, err := s.pool.Query(ctx, query)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var st model.EvaluationStat
		if err := rows.Scan(&st.Value, &st.Count); err != nil {
			return err
		}
		*out = append(*out, st)
	}
	return rows.Err()
}
