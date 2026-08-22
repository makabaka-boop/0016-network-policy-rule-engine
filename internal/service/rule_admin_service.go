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

// ErrNoMatchingVersion indicates a rollback target that has no restorable
// snapshot.
var ErrNoMatchingVersion = errors.New("no restorable snapshot")

// UpdateRuleInput carries the full replacement values for an existing rule.
type UpdateRuleInput struct {
	ID         uuid.UUID
	SourceCIDR string
	DestCIDR   string
	Protocol   model.Protocol
	PortStart  int
	PortEnd    int
	Action     model.Action
	Priority   int
	Status     model.Status
	Operator   string
}

// UpdateRule validates, persists and snapshots the replacement of a rule.
func (s *RuleService) UpdateRule(ctx context.Context, in UpdateRuleInput) (*model.Rule, error) {
	if err := validateRuleFields(in.SourceCIDR, in.DestCIDR, in.Protocol, in.PortStart, in.PortEnd, in.Action, in.Priority, in.Status); err != nil {
		return nil, err
	}
	existing, err := s.store.GetRule(ctx, in.ID)
	if err != nil {
		return nil, err
	}
	before := ruleFromRow(existing)
	after := &model.Rule{
		ID:         in.ID,
		SourceCIDR: in.SourceCIDR,
		DestCIDR:   in.DestCIDR,
		Protocol:   in.Protocol,
		PortStart:  in.PortStart,
		PortEnd:    in.PortEnd,
		Action:     in.Action,
		Priority:   in.Priority,
		Status:     in.Status,
		CreatedAt:  before.CreatedAt,
	}
	beforeJSON, err := json.Marshal(ruleSnapshot(*before))
	if err != nil {
		return nil, err
	}
	afterJSON, err := json.Marshal(ruleSnapshot(*after))
	if err != nil {
		return nil, err
	}
	if err := s.store.UpdateRule(ctx, *after, in.Operator, beforeJSON, afterJSON); err != nil {
		if errors.Is(err, repository.ErrPriorityConflict) {
			return nil, ErrPriorityConflict
		}
		return nil, err
	}
	return after, nil
}

// DeleteRule removes a rule and records its snapshot.
func (s *RuleService) DeleteRule(ctx context.Context, id uuid.UUID, operator string) error {
	existing, err := s.store.GetRule(ctx, id)
	if err != nil {
		return err
	}
	beforeJSON, err := json.Marshal(ruleSnapshot(*ruleFromRow(existing)))
	if err != nil {
		return err
	}
	return s.store.DeleteRule(ctx, id, operator, beforeJSON)
}

// RollbackInput identifies a rule and the version snapshot to restore.
type RollbackInput struct {
	RuleID    uuid.UUID
	VersionID uuid.UUID
	Operator  string
}

// Rollback restores a rule to the contents captured in one of its version
// snapshots. It reads the snapshot, reconstructs the rule fields and performs
// a normal update that records its own UPDATE version entry.
func (s *RuleService) Rollback(ctx context.Context, in RollbackInput) (*model.Rule, error) {
	version, err := s.store.GetRuleVersion(ctx, in.VersionID)
	if err != nil {
		return nil, err
	}
	if version.RuleID != in.RuleID {
		return nil, ErrNoMatchingVersion
	}

	var snap ruleSnapshotData
	raw := version.AfterJSON
	if len(raw) == 0 {
		raw = version.BeforeJSON
	}
	if len(raw) == 0 {
		return nil, ErrNoMatchingVersion
	}
	if err := json.Unmarshal(raw, &snap); err != nil {
		return nil, fmt.Errorf("decode snapshot: %w", err)
	}

	return s.UpdateRule(ctx, UpdateRuleInput{
		ID:         in.RuleID,
		SourceCIDR: snap.SourceCIDR,
		DestCIDR:   snap.DestCIDR,
		Protocol:   snap.Protocol,
		PortStart:  snap.PortStart,
		PortEnd:    snap.PortEnd,
		Action:     snap.Action,
		Priority:   snap.Priority,
		Status:     snap.Status,
		Operator:   in.Operator,
	})
}

// ruleSnapshotData is the JSON shape produced by ruleSnapshot.
type ruleSnapshotData struct {
	SourceCIDR string         `json:"source_cidr"`
	DestCIDR   string         `json:"dest_cidr"`
	Protocol   model.Protocol `json:"protocol"`
	PortStart  int            `json:"port_start"`
	PortEnd    int            `json:"port_end"`
	Action     model.Action   `json:"action"`
	Priority   int            `json:"priority"`
	Status     model.Status   `json:"status"`
}

func validateRuleFields(sourceCIDR, destCIDR string, protocol model.Protocol, portStart, portEnd int, action model.Action, priority int, status model.Status) error {
	if err := engine.ValidateRule(engine.RuleInput{
		SourceCIDR: sourceCIDR,
		DestCIDR:   destCIDR,
		Protocol:   protocol,
		PortStart:  portStart,
		PortEnd:    portEnd,
		Action:     action,
		Priority:   priority,
	}); err != nil {
		return err
	}
	if status != model.StatusActive && status != model.StatusDisabled {
		return &engine.ValidationError{Code: "INVALID_STATUS", Message: "status must be ACTIVE or DISABLED"}
	}
	return nil
}
