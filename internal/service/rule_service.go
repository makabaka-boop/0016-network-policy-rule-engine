package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/example/network-policy-rule-engine/internal/engine"
	"github.com/example/network-policy-rule-engine/internal/model"
	"github.com/example/network-policy-rule-engine/internal/repository"
	"github.com/google/uuid"
)

// Errors surfaced to the API layer with stable codes.
var (
	ErrPriorityConflict = errors.New("priority conflict")
	ErrRuleNotFound     = errors.New("rule not found")
)

// RuleService coordinates rule CRUD, versioning and persistence.
type RuleService struct {
	store *repository.Store
}

// NewRuleService constructs a RuleService.
func NewRuleService(store *repository.Store) *RuleService {
	return &RuleService{store: store}
}

// CreateRuleInput is the validated API payload for rule creation.
type CreateRuleInput struct {
	SourceCIDR string
	DestCIDR   string
	Protocol   model.Protocol
	PortStart  int
	PortEnd    int
	Action     model.Action
	Priority   int
	Operator   string
}

// CreateRule validates, persists and snapshots a new rule. It returns the
// created rule or a ValidationError / ErrPriorityConflict.
func (s *RuleService) CreateRule(ctx context.Context, in CreateRuleInput) (*model.Rule, error) {
	if err := engine.ValidateRule(engine.RuleInput{
		SourceCIDR: in.SourceCIDR,
		DestCIDR:   in.DestCIDR,
		Protocol:   in.Protocol,
		PortStart:  in.PortStart,
		PortEnd:    in.PortEnd,
		Action:     in.Action,
		Priority:   in.Priority,
	}); err != nil {
		return nil, err
	}

	r := model.Rule{
		ID:         uuid.New(),
		SourceCIDR: in.SourceCIDR,
		DestCIDR:   in.DestCIDR,
		Protocol:   in.Protocol,
		PortStart:  in.PortStart,
		PortEnd:    in.PortEnd,
		Action:     in.Action,
		Priority:   in.Priority,
		Status:     model.StatusActive,
	}
	afterJSON, err := json.Marshal(ruleSnapshot(r))
	if err != nil {
		return nil, err
	}
	if err := s.store.CreateRule(ctx, r, in.Operator, afterJSON); err != nil {
		if errors.Is(err, repository.ErrPriorityConflict) {
			return nil, ErrPriorityConflict
		}
		return nil, err
	}
	return &r, nil
}

func ruleSnapshot(r model.Rule) map[string]any {
	return map[string]any{
		"id":          r.ID,
		"source_cidr": r.SourceCIDR,
		"dest_cidr":   r.DestCIDR,
		"protocol":    r.Protocol,
		"port_start":  r.PortStart,
		"port_end":    r.PortEnd,
		"action":      r.Action,
		"priority":    r.Priority,
		"status":      r.Status,
	}
}

// GetRule returns a rule by ID.
func (s *RuleService) GetRule(ctx context.Context, id uuid.UUID) (*model.Rule, error) {
	row, err := s.store.GetRule(ctx, id)
	if err != nil {
		return nil, err
	}
	return ruleFromRow(row), nil
}

// ListRules returns all active rules.
func (s *RuleService) ListRules(ctx context.Context) ([]model.Rule, error) {
	rows, err := s.store.ListRules(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]model.Rule, 0, len(rows))
	for _, r := range rows {
		out = append(out, *ruleFromRow(&r))
	}
	return out, nil
}

// RuleListInput carries filters and pagination for listing rules.
type RuleListInput struct {
	SourceCIDR string
	DestCIDR   string
	Protocol   model.Protocol
	Action     model.Action
	Priority   int
	Size       int
	Offset     int
}

// RuleListPage is a page of rules plus the total matching count.
type RuleListPage struct {
	Items []*model.Rule
	Total int
}

// ListRulesFiltered returns a filtered, paginated list of rules.
func (s *RuleService) ListRulesFiltered(ctx context.Context, in RuleListInput) (*RuleListPage, error) {
	page, err := s.store.ListRulesFiltered(ctx, repository.RuleFilter{
		SourceCIDR: in.SourceCIDR,
		DestCIDR:   in.DestCIDR,
		Protocol:   in.Protocol,
		Action:     in.Action,
		Priority:   in.Priority,
	}, in.Size, in.Offset)
	if err != nil {
		return nil, err
	}
	out := make([]*model.Rule, 0, len(page.Items))
	for i := range page.Items {
		out = append(out, ruleFromRow(&page.Items[i]))
	}
	return &RuleListPage{Items: out, Total: page.Total}, nil
}

// ListRuleVersions returns version snapshots for a rule.
func (s *RuleService) ListRuleVersions(ctx context.Context, id uuid.UUID) ([]model.RuleVersion, error) {
	return s.store.ListRuleVersions(ctx, id)
}

func ruleFromRow(r *repository.RuleRow) *model.Rule {
	return &model.Rule{
		ID:         r.ID,
		SourceCIDR: r.SourceCIDR,
		DestCIDR:   r.DestCIDR,
		Protocol:   r.Protocol,
		PortStart:  r.PortStart,
		PortEnd:    r.PortEnd,
		Action:     r.Action,
		Priority:   r.Priority,
		Status:     r.Status,
	}
}

// MatchReasonFor builds the match reason string for an evaluation result.
func MatchReasonFor(m *engine.Match) string {
	if m == nil {
		return ""
	}
	return fmt.Sprintf("longest_prefix_match source=%s dest=%s priority=%d",
		m.SourceCIDR, m.DestCIDR, m.Rule.Priority)
}
