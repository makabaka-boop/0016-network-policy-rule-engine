package service

import (
	"context"

	"github.com/example/network-policy-rule-engine/internal/model"
	"github.com/example/network-policy-rule-engine/internal/repository"
)

// StatsService exposes aggregated decision history.
type StatsService struct {
	store *repository.Store
}

// NewStatsService constructs a StatsService.
func NewStatsService(store *repository.Store) *StatsService {
	return &StatsService{store: store}
}

// Stats returns decision history aggregated by protocol, action and hour.
func (s *StatsService) Stats(ctx context.Context) (*model.EvaluationStats, error) {
	stats, err := s.store.EvaluationStats(ctx)
	if err != nil {
		return nil, err
	}
	return &stats, nil
}
