package service

import (
	"context"
	"fmt"
	"net"

	"github.com/example/network-policy-rule-engine/internal/engine"
	"github.com/example/network-policy-rule-engine/internal/model"
	"github.com/example/network-policy-rule-engine/internal/repository"
	"github.com/google/uuid"
)

// ConflictService detects overlaps (CONFLICT) and full shadows (SHADOW) among
// active rules and persists conflict reports.
type ConflictService struct {
	store *repository.Store
}

// NewConflictService constructs a ConflictService.
func NewConflictService(store *repository.Store) *ConflictService {
	return &ConflictService{store: store}
}

// Conflict is a detected relation between two rules.
type Conflict struct {
	RuleAID uuid.UUID          `json:"rule_a_id"`
	RuleBID uuid.UUID          `json:"rule_b_id"`
	Type    model.ConflictType `json:"type"`
	Detail  string             `json:"detail"`
}

// CheckInput optionally scopes detection to a set of rule ids.
type CheckInput struct {
	RuleIDs []uuid.UUID `json:"rule_ids"`
}

// CheckResult is the API-facing conflict detection result.
type CheckResult struct {
	Conflicts []Conflict `json:"conflicts"`
	Shadows   []Conflict `json:"shadows"`
}

// Check runs conflict detection across active rules and persists reports.
func (s *ConflictService) Check(ctx context.Context, in CheckInput) (*CheckResult, error) {
	rows, err := s.store.ListRules(ctx)
	if err != nil {
		return nil, err
	}
	rows = filterByIDs(rows, in.RuleIDs)

	result := &CheckResult{Conflicts: []Conflict{}, Shadows: []Conflict{}}

	for i := 0; i < len(rows); i++ {
		for j := i + 1; j < len(rows); j++ {
			a, b := rows[i], rows[j]
			ea := toRuleInput(a)
			eb := toRuleInput(b)
			if !engine.Overlap(ea, eb) {
				continue
			}
			if a.Action != b.Action {
				c := Conflict{
					RuleAID: a.ID,
					RuleBID: b.ID,
					Type:    model.ConflictTypeConflict,
					Detail:  fmt.Sprintf("overlap source=%s/%s dest=%s/%s protocol=%s/%s", a.SourceCIDR, b.SourceCIDR, a.DestCIDR, b.DestCIDR, a.Protocol, b.Protocol),
				}
				result.Conflicts = append(result.Conflicts, c)
				s.persistConflict(ctx, c)
			} else if shadows(a, b) {
				c := Conflict{
					RuleAID: a.ID,
					RuleBID: b.ID,
					Type:    model.ConflictTypeShadow,
					Detail:  "higher priority rule fully covers lower priority rule",
				}
				result.Shadows = append(result.Shadows, c)
				s.persistConflict(ctx, c)
			}
		}
	}

	// Joint shadow detection: a lower priority rule may be fully covered by the
	// union of several higher priority rules of the same action.
	s.detectUnionShadows(ctx, rows, result)
	return result, nil
}

// detectUnionShadows finds rules fully covered by multiple higher-priority
// rules using per-dimension union coverage.
func (s *ConflictService) detectUnionShadows(ctx context.Context, rows []repository.RuleRow, result *CheckResult) {
	if len(rows) < 2 {
		return
	}
	for _, target := range rows {
		targetShadow := shadowRuleOf(target)
		var higher []engine.ShadowRule
		var higherIDs []uuid.UUID
		alreadySingleShadowed := false
		for _, c := range rows {
			if c.Priority < target.Priority {
				higher = append(higher, shadowRuleOf(c))
				higherIDs = append(higherIDs, c.ID)
				// A single higher rule that fully covers the target is already
				// reported by the pairwise loop; avoid duplicate joint reports.
				if shadows(c, target) {
					alreadySingleShadowed = true
				}
			}
		}
		if alreadySingleShadowed {
			continue
		}
		if !engine.UnionShadow(targetShadow, higher) {
			continue
		}
		ref := uuid.Nil
		for i, c := range higher {
			if c.Action == target.Action {
				ref = higherIDs[i]
				break
			}
		}
		c := Conflict{
			RuleAID: ref,
			RuleBID: target.ID,
			Type:    model.ConflictTypeShadow,
			Detail:  "rule fully covered by union of multiple higher priority rules",
		}
		result.Shadows = append(result.Shadows, c)
		s.persistConflict(ctx, c)
	}
}

// shadowRuleOf converts a repository row into the engine's normalized shadow
// view, carrying the rule id for report referencing.
func shadowRuleOf(r repository.RuleRow) engine.ShadowRule {
	return engine.ShadowRule{
		SourceCIDR: r.SourceCIDR,
		DestCIDR:   r.DestCIDR,
		Protocol:   r.Protocol,
		PortStart:  r.PortStart,
		PortEnd:    r.PortEnd,
		Action:     r.Action,
		Priority:   r.Priority,
	}
}

func (s *ConflictService) persistConflict(ctx context.Context, c Conflict) {
	_ = s.store.InsertConflictReport(ctx, model.ConflictReport{
		ID:           uuid.New(),
		RuleAID:      c.RuleAID,
		RuleBID:      c.RuleBID,
		ConflictType: c.Type,
		Detail:       c.Detail,
	})
}

// ListReports returns previously persisted conflict reports.
func (s *ConflictService) ListReports(ctx context.Context) ([]model.ConflictReport, error) {
	return s.store.ListConflictReports(ctx)
}

// shadows reports whether rule a fully shadows rule b (same action). A rule
// shadows another when its network ranges fully contain the other's, its port
// range fully contains the other's, protocols match, and priority is higher.
func shadows(a, b repository.RuleRow) bool {
	if a.ID == b.ID {
		return false
	}
	if a.Action != b.Action {
		return false
	}
	if a.Priority >= b.Priority {
		return false
	}
	if a.Protocol != b.Protocol && a.Protocol != model.ProtocolAny {
		return false
	}
	if !cidrContains(a.SourceCIDR, b.SourceCIDR) || !cidrContains(a.DestCIDR, b.DestCIDR) {
		return false
	}
	if !(a.PortStart <= b.PortStart && a.PortEnd >= b.PortEnd) {
		return false
	}
	return true
}

func cidrContains(outer, inner string) bool {
	on, err := parseNet(outer)
	if err != nil {
		return false
	}
	inn, err := parseNet(inner)
	if err != nil {
		return false
	}
	// The outer network contains the inner network when the inner network's
	// base address lies inside the outer network and the outer prefix is not
	// narrower than the inner prefix.
	return on.Contains(inn.IP) && maskLen(on) <= maskLen(inn)
}

func parseNet(s string) (*net.IPNet, error) {
	_, n, err := net.ParseCIDR(s)
	return n, err
}

func maskLen(n *net.IPNet) int {
	ones, _ := n.Mask.Size()
	return ones
}

func filterByIDs(rows []repository.RuleRow, ids []uuid.UUID) []repository.RuleRow {
	if len(ids) == 0 {
		return rows
	}
	set := make(map[uuid.UUID]bool, len(ids))
	for _, id := range ids {
		set[id] = true
	}
	out := make([]repository.RuleRow, 0, len(rows))
	for _, r := range rows {
		if set[r.ID] {
			out = append(out, r)
		}
	}
	return out
}

func toRuleInput(r repository.RuleRow) engine.RuleInput {
	return engine.RuleInput{
		SourceCIDR: r.SourceCIDR,
		DestCIDR:   r.DestCIDR,
		Protocol:   r.Protocol,
		PortStart:  r.PortStart,
		PortEnd:    r.PortEnd,
		Action:     r.Action,
		Priority:   r.Priority,
	}
}
