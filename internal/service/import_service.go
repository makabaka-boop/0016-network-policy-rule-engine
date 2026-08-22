package service

import (
	"context"
	"strconv"

	"github.com/example/network-policy-rule-engine/internal/engine"
	"github.com/example/network-policy-rule-engine/internal/model"
	"github.com/example/network-policy-rule-engine/internal/repository"
	"github.com/google/uuid"
)

// ImportRule is a single candidate rule within a batch import request.
type ImportRule struct {
	SourceCIDR string         `json:"source_cidr"`
	DestCIDR   string         `json:"dest_cidr"`
	Protocol   model.Protocol `json:"protocol"`
	PortStart  int            `json:"port_start"`
	PortEnd    int            `json:"port_end"`
	Action     model.Action   `json:"action"`
	Priority   int            `json:"priority"`
}

// ImportIssue describes a validation problem found while reviewing a batch.
type ImportIssue struct {
	Index int    `json:"index"`
	Code  string `json:"code"`
	Msg   string `json:"message"`
}

// ImportPreview is the result of a batch import simulation. It never mutates
// the database; it reports per-rule validation errors, intra-batch priority
// collisions and draft conflict previews against existing active rules.
type ImportPreview struct {
	Total          int             `json:"total"`
	Valid          int             `json:"valid"`
	Issues         []ImportIssue   `json:"issues"`
	DraftConflicts []DraftConflict `json:"draft_conflicts,omitempty"`
}

// DraftConflict is a previewed overlap between a candidate rule (by index)
// and an existing rule (by id).
type DraftConflict struct {
	Index  int                `json:"index"`
	RuleID uuid.UUID          `json:"rule_id"`
	Type   model.ConflictType `json:"type"`
	Detail string             `json:"detail"`
}

// ImportService simulates batch rule ingestion without persisting anything.
type ImportService struct {
	store *repository.Store
}

// NewImportService constructs an ImportService.
func NewImportService(store *repository.Store) *ImportService {
	return &ImportService{store: store}
}

// Preview validates every candidate rule, detects intra-batch priority
// collisions and previews conflicts against currently active rules.
func (s *ImportService) Preview(ctx context.Context, rules []ImportRule) (*ImportPreview, error) {
	preview := &ImportPreview{
		Total:          len(rules),
		Issues:         []ImportIssue{},
		DraftConflicts: []DraftConflict{},
	}

	existing, err := s.store.ListAllRules(ctx)
	if err != nil {
		return nil, err
	}

	seen := map[int]int{} // priority -> batch index
	validInputs := make([]engine.RuleInput, 0, len(rules))
	validIndices := make([]int, 0, len(rules))

	for i, r := range rules {
		in := engine.RuleInput{
			SourceCIDR: r.SourceCIDR,
			DestCIDR:   r.DestCIDR,
			Protocol:   r.Protocol,
			PortStart:  r.PortStart,
			PortEnd:    r.PortEnd,
			Action:     r.Action,
			Priority:   r.Priority,
		}
		if err := engine.ValidateRule(in); err != nil {
			ve := err.(*engine.ValidationError)
			preview.Issues = append(preview.Issues, ImportIssue{Index: i, Code: ve.Code, Msg: ve.Message})
			continue
		}
		if j, ok := seen[r.Priority]; ok {
			preview.Issues = append(preview.Issues, ImportIssue{
				Index: i,
				Code:  "PRIORITY_CONFLICT",
				Msg:   "duplicate priority within batch (conflicts with index " + strconv.Itoa(j) + ")",
			})
			continue
		}
		seen[r.Priority] = i
		validInputs = append(validInputs, in)
		validIndices = append(validIndices, i)
	}
	preview.Valid = len(validInputs)

	for k, in := range validInputs {
		idx := validIndices[k]
		for _, ex := range existing {
			if in.Priority == ex.Priority {
				preview.Issues = append(preview.Issues, ImportIssue{
					Index: idx,
					Code:  "PRIORITY_CONFLICT",
					Msg:   "priority conflicts with existing rule " + ex.ID.String(),
				})
			}
			exIn := engine.RuleInput{
				SourceCIDR: ex.SourceCIDR,
				DestCIDR:   ex.DestCIDR,
				Protocol:   ex.Protocol,
				PortStart:  ex.PortStart,
				PortEnd:    ex.PortEnd,
				Action:     ex.Action,
				Priority:   ex.Priority,
			}
			if !engine.Overlap(in, exIn) {
				continue
			}
			if in.Action != ex.Action {
				preview.DraftConflicts = append(preview.DraftConflicts, DraftConflict{
					Index:  idx,
					RuleID: ex.ID,
					Type:   model.ConflictTypeConflict,
					Detail: "draft overlaps existing rule with different action",
				})
			}
		}
	}
	return preview, nil
}
