package engine

import (
	"testing"

	"github.com/example/network-policy-rule-engine/internal/model"
)

func TestLongestPrefixMatch(t *testing.T) {
	rules := []Candidate{
		{ID: "r8", Rule: ruleIn("10.0.0.0/8", "0.0.0.0/0", model.ProtocolAny, 0, 65535, model.ActionDeny, 100)},
		{ID: "r24", Rule: ruleIn("10.0.0.0/24", "0.0.0.0/0", model.ProtocolAny, 0, 65535, model.ActionAllow, 200)},
	}
	decision, matched, conflict, err := Evaluate(flowIn("10.0.0.5", "1.2.3.4", model.ProtocolTCP, 1000, 80), rules)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if matched == nil || matched.RuleID != "r24" {
		t.Fatalf("expected /24 rule to match, got %+v", matched)
	}
	if decision != model.ActionAllow {
		t.Fatalf("expected ALLOW, got %s", decision)
	}
	if conflict {
		t.Fatalf("unexpected conflict")
	}
}

func TestPriorityOrdering(t *testing.T) {
	rules := []Candidate{
		{ID: "low", Rule: ruleIn("10.0.0.0/24", "0.0.0.0/0", model.ProtocolAny, 0, 65535, model.ActionDeny, 200)},
		{ID: "high", Rule: ruleIn("10.0.0.0/24", "0.0.0.0/0", model.ProtocolAny, 0, 65535, model.ActionAllow, 100)},
	}
	decision, matched, _, err := Evaluate(flowIn("10.0.0.9", "1.2.3.4", model.ProtocolUDP, 1000, 53), rules)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if matched == nil || matched.RuleID != "high" {
		t.Fatalf("expected higher priority rule, got %+v", matched)
	}
	if decision != model.ActionAllow {
		t.Fatalf("expected ALLOW, got %s", decision)
	}
}

func TestPortRangeBoundaries(t *testing.T) {
	rules := []Candidate{
		{ID: "r", Rule: ruleIn("10.0.0.0/24", "0.0.0.0/0", model.ProtocolTCP, 80, 443, model.ActionAllow, 100)},
	}
	decision, matched, _, err := Evaluate(flowIn("10.0.0.9", "1.2.3.4", model.ProtocolTCP, 1000, 80), rules)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if matched == nil {
		t.Fatalf("expected match at inclusive start")
	}
	decision, matched, _, _ = Evaluate(flowIn("10.0.0.9", "1.2.3.4", model.ProtocolTCP, 1000, 443), rules)
	if matched == nil {
		t.Fatalf("expected match at inclusive end")
	}
	_ = decision
}

func TestProtocolAnyMatchesAll(t *testing.T) {
	for _, p := range []model.Protocol{model.ProtocolTCP, model.ProtocolUDP, model.ProtocolICMP} {
		rules := []Candidate{
			{ID: "r", Rule: ruleIn("10.0.0.0/24", "0.0.0.0/0", model.ProtocolAny, 0, 65535, model.ActionAllow, 100)},
		}
		_, matched, _, err := Evaluate(flowIn("10.0.0.9", "1.2.3.4", p, 0, 0), rules)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if matched == nil {
			t.Fatalf("expected ANY to match %s", p)
		}
	}
}

func TestDefaultDeny(t *testing.T) {
	decision, matched, _, err := Evaluate(flowIn("10.0.0.9", "1.2.3.4", model.ProtocolTCP, 1000, 80), nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if matched != nil {
		t.Fatalf("expected no match")
	}
	if decision != model.ActionDeny {
		t.Fatalf("expected DENY, got %s", decision)
	}
}

func TestConflictSamePrefixDifferentAction(t *testing.T) {
	rules := []Candidate{
		{ID: "a", Rule: ruleIn("10.0.0.0/24", "0.0.0.0/0", model.ProtocolAny, 0, 65535, model.ActionAllow, 100)},
		{ID: "b", Rule: ruleIn("10.0.0.0/24", "0.0.0.0/0", model.ProtocolAny, 0, 65535, model.ActionDeny, 200)},
	}
	decision, matched, conflict, err := Evaluate(flowIn("10.0.0.9", "1.2.3.4", model.ProtocolTCP, 1000, 80), rules)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !conflict {
		t.Fatalf("expected conflict detected")
	}
	if matched == nil || matched.RuleID != "a" {
		t.Fatalf("expected higher priority rule a, got %+v", matched)
	}
	if decision != model.ActionAllow {
		t.Fatalf("expected ALLOW, got %s", decision)
	}
}

func TestOverlap(t *testing.T) {
	a := ruleIn("10.0.0.0/24", "192.168.1.0/24", model.ProtocolTCP, 80, 443, model.ActionAllow, 100)
	b := ruleIn("10.0.0.0/16", "192.168.0.0/16", model.ProtocolTCP, 22, 443, model.ActionDeny, 200)
	if !Overlap(a, b) {
		t.Fatalf("expected overlap")
	}
	c := ruleIn("192.168.10.0/24", "10.0.0.0/24", model.ProtocolTCP, 80, 443, model.ActionAllow, 100)
	if Overlap(a, c) {
		t.Fatalf("expected no overlap for disjoint networks")
	}
}

func TestValidateRule(t *testing.T) {
	if err := ValidateRule(ruleIn("10.0.0.0/24", "192.168.1.0/24", model.ProtocolTCP, 80, 443, model.ActionAllow, 100)); err != nil {
		t.Fatalf("expected valid, got %v", err)
	}
	if err := ValidateRule(ruleIn("bad", "192.168.1.0/24", model.ProtocolTCP, 80, 443, model.ActionAllow, 100)); err == nil {
		t.Fatalf("expected invalid CIDR error")
	}
	if err := ValidateRule(ruleIn("10.0.0.0/24", "192.168.1.0/24", model.ProtocolTCP, 443, 80, model.ActionAllow, 100)); err == nil {
		t.Fatalf("expected port range error")
	}
	if err := ValidateRule(ruleIn("10.0.0.0/24", "192.168.1.0/24", model.ProtocolICMP, 1, 1, model.ActionAllow, 100)); err == nil {
		t.Fatalf("expected ICMP port range error")
	}
	if err := ValidateRule(ruleIn("10.0.0.0/24", "2001:db8::/32", model.ProtocolTCP, 80, 443, model.ActionAllow, 100)); err == nil {
		t.Fatalf("expected version mismatch error")
	}
}

func ruleIn(src, dst string, proto model.Protocol, ps, pe int, action model.Action, prio int) RuleInput {
	return RuleInput{SourceCIDR: src, DestCIDR: dst, Protocol: proto, PortStart: ps, PortEnd: pe, Action: action, Priority: prio}
}

func flowIn(src, dst string, proto model.Protocol, sp, dp int) FlowInput {
	return FlowInput{SourceIP: src, DestIP: dst, Protocol: proto, SourcePort: sp, DestPort: dp}
}
