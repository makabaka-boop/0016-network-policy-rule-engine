package model

import (
	"time"

	"github.com/google/uuid"
)

// Action is the decision a rule enforces on matching traffic.
type Action string

const (
	ActionAllow Action = "ALLOW"
	ActionDeny  Action = "DENY"
)

// Protocol enumerates supported IP protocols (or ANY as a wildcard).
type Protocol string

const (
	ProtocolTCP  Protocol = "TCP"
	ProtocolUDP  Protocol = "UDP"
	ProtocolICMP Protocol = "ICMP"
	ProtocolAny  Protocol = "ANY"
)

// Status represents the lifecycle state of a rule.
type Status string

const (
	StatusActive   Status = "ACTIVE"
	StatusDisabled Status = "DISABLED"
)

// ChangeType classifies a rule version mutation.
type ChangeType string

const (
	ChangeCreate ChangeType = "CREATE"
	ChangeUpdate ChangeType = "UPDATE"
	ChangeDelete ChangeType = "DELETE"
)

// ConflictType classifies a detected conflict.
type ConflictType string

const (
	ConflictTypeConflict ConflictType = "CONFLICT"
	ConflictTypeShadow   ConflictType = "SHADOW"
)

// Rule is a persisted access control rule.
type Rule struct {
	ID         uuid.UUID `json:"id"`
	SourceCIDR string    `json:"source_cidr"`
	DestCIDR   string    `json:"dest_cidr"`
	Protocol   Protocol  `json:"protocol"`
	PortStart  int       `json:"port_start"`
	PortEnd    int       `json:"port_end"`
	Action     Action    `json:"action"`
	Priority   int       `json:"priority"`
	Status     Status    `json:"status"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// RuleVersion records an immutable snapshot of a rule change.
type RuleVersion struct {
	ID         uuid.UUID  `json:"id"`
	RuleID     uuid.UUID  `json:"rule_id"`
	ChangeType ChangeType `json:"change_type"`
	BeforeJSON []byte     `json:"before_json,omitempty"`
	AfterJSON  []byte     `json:"after_json,omitempty"`
	Operator   string     `json:"operator"`
	CreatedAt  time.Time  `json:"created_at"`
}

// FlowEvaluation records a single traffic evaluation decision.
type FlowEvaluation struct {
	ID            uuid.UUID  `json:"id"`
	SourceIP      string     `json:"source_ip"`
	DestIP        string     `json:"dest_ip"`
	Protocol      Protocol   `json:"protocol"`
	SourcePort    int        `json:"source_port"`
	DestPort      int        `json:"dest_port"`
	Decision      Action     `json:"decision"`
	MatchedRuleID *uuid.UUID `json:"matched_rule_id,omitempty"`
	MatchReason   string     `json:"match_reason"`
	EvaluatedAt   time.Time  `json:"evaluated_at"`
}

// BindMatchedRuleID attaches the selected rule identifier to an evaluation.
func (e *FlowEvaluation) BindMatchedRuleID(ruleID *uuid.UUID) {
	e.MatchedRuleID = ruleID
}

// ConflictReport records a detected conflict or shadow.
type ConflictReport struct {
	ID           uuid.UUID    `json:"id"`
	RuleAID      uuid.UUID    `json:"rule_a_id"`
	RuleBID      uuid.UUID    `json:"rule_b_id"`
	ConflictType ConflictType `json:"conflict_type"`
	Detail       string       `json:"detail"`
	CreatedAt    time.Time    `json:"created_at"`
}
