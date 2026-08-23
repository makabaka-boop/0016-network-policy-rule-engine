package engine

import (
	"errors"
	"net"

	"github.com/example/network-policy-rule-engine/internal/model"
)

// RuleInput is the normalized input used by the matching engine.
type RuleInput struct {
	SourceCIDR string
	DestCIDR   string
	Protocol   model.Protocol
	PortStart  int
	PortEnd    int
	Action     model.Action
	Priority   int
}

// Prefixlen returns the number of significant bits in the given CIDR network.
func Prefixlen(cidr string) (int, error) {
	_, n, err := net.ParseCIDR(cidr)
	if err != nil {
		return 0, err
	}
	ones, _ := n.Mask.Size()
	return ones, nil
}

// IPInCIDR reports whether ip is contained within the cidr network.
func IPInCIDR(ipStr, cidr string) (bool, error) {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false, errors.New("invalid ip: " + ipStr)
	}
	_, n, err := net.ParseCIDR(cidr)
	if err != nil {
		return false, err
	}
	return n.Contains(ip), nil
}

// portInRange reports whether p is inside [start, end].
func portInRange(p, start, end int) bool {
	return p >= start && p <= end
}

// protocolMatches reports whether a rule protocol matches a flow protocol.
func protocolMatches(rule, flow model.Protocol) bool {
	if rule == model.ProtocolAny {
		return true
	}
	return rule == flow
}

// Match describes the result of evaluating one flow against candidate rules.
type Match struct {
	Rule            RuleInput
	RuleID          string
	SourcePrefixLen int
	DestPrefixLen   int
	SourceCIDR      string
	DestCIDR        string
}

// Evaluate selects the best matching rule using priority ordering and longest
// prefix matching. It returns the match and a conflict flag when two candidate
// rules share the longest prefix length but differ in action. The decision is
// taken from the higher priority (lower numeric) rule.
func Evaluate(flow FlowInput, rules []Candidate) (decision model.Action, matched *Match, conflict bool, err error) {
	if err := validateFlow(flow); err != nil {
		return "", nil, false, err
	}

	var best *Match
	var bestComposite int
	var bestAction model.Action
	conflict = false

	for _, c := range rules {
		if !protocolMatches(c.Rule.Protocol, flow.Protocol) {
			continue
		}
		if c.Rule.PortStart != 0 || c.Rule.PortEnd != 65535 {
			if !portInRange(flow.DestPort, c.Rule.PortStart, c.Rule.PortEnd) {
				continue
			}
		}
		okSrc, err := IPInCIDR(flow.SourceIP, c.Rule.SourceCIDR)
		if err != nil || !okSrc {
			continue
		}
		okDst, err := IPInCIDR(flow.DestIP, c.Rule.DestCIDR)
		if err != nil || !okDst {
			continue
		}

		srcPL, _ := Prefixlen(c.Rule.SourceCIDR)
		dstPL, _ := Prefixlen(c.Rule.DestCIDR)
		composite := srcPL + dstPL

		m := &Match{
			Rule:            c.Rule,
			RuleID:          c.ID,
			SourcePrefixLen: srcPL,
			DestPrefixLen:   dstPL,
			SourceCIDR:      c.Rule.SourceCIDR,
			DestCIDR:        c.Rule.DestCIDR,
		}

		if best == nil || composite > bestComposite || (composite == bestComposite && c.Rule.Priority < best.Rule.Priority) {
			if best != nil && composite == bestComposite && c.Rule.Action != best.Rule.Action {
				conflict = true
			}
			best = m
			bestComposite = composite
			bestAction = c.Rule.Action
		} else if composite == bestComposite {
			if c.Rule.Action != best.Rule.Action {
				conflict = true
			}
		}
	}

	if best == nil {
		return model.ActionDeny, nil, false, nil
	}
	return bestAction, best, conflict, nil
}

// Candidate pairs a rule with its identity for matching purposes.
type Candidate struct {
	ID   string
	Rule RuleInput
}

// FlowInput is a traffic sample to evaluate.
type FlowInput struct {
	SourceIP   string
	DestIP     string
	Protocol   model.Protocol
	SourcePort int
	DestPort   int
}

func validateFlow(f FlowInput) error {
	if net.ParseIP(f.SourceIP) == nil {
		return &ValidationError{Code: "INVALID_IP", Message: "invalid source_ip: " + f.SourceIP}
	}
	if net.ParseIP(f.DestIP) == nil {
		return &ValidationError{Code: "INVALID_IP", Message: "invalid dest_ip: " + f.DestIP}
	}
	if err := validateProtocol(f.Protocol); err != nil {
		return err
	}
	if f.SourcePort < 0 || f.SourcePort > 65535 || f.DestPort < 0 || f.DestPort > 65535 {
		return &ValidationError{Code: "INVALID_PORT", Message: "ports must be between 0 and 65535"}
	}
	return nil
}

// Overlap reports whether two rules overlap on all of: source, dest, protocol
// and port range. It is used for conflict detection.
func Overlap(a, b RuleInput) bool {
	if a.Protocol != b.Protocol && a.Protocol != model.ProtocolAny && b.Protocol != model.ProtocolAny {
		return false
	}
	if !cidrOverlap(a.SourceCIDR, b.SourceCIDR) {
		return false
	}
	if !cidrOverlap(a.DestCIDR, b.DestCIDR) {
		return false
	}
	if !portRangeOverlap(a.PortStart, a.PortEnd, b.PortStart, b.PortEnd) {
		return false
	}
	return true
}

func cidrOverlap(a, b string) bool {
	_, na, err := net.ParseCIDR(a)
	if err != nil {
		return false
	}
	_, nb, err := net.ParseCIDR(b)
	if err != nil {
		return false
	}
	return na.Contains(nb.IP) || nb.Contains(na.IP)
}

func portRangeOverlap(aStart, aEnd, bStart, bEnd int) bool {
	return aStart <= bEnd && bStart <= aEnd
}
