package service

import (
	"testing"

	"github.com/example/network-policy-rule-engine/internal/model"
	"github.com/example/network-policy-rule-engine/internal/repository"
	"github.com/google/uuid"
)

func TestShadowSingleRule(t *testing.T) {
	a := repository.RuleRow{
		ID:         uuid.New(),
		SourceCIDR: "10.0.0.0/8",
		DestCIDR:   "0.0.0.0/0",
		Protocol:   model.ProtocolAny,
		PortStart:  0,
		PortEnd:    65535,
		Action:     model.ActionAllow,
		Priority:   100,
	}
	b := a
	b.ID = uuid.New()
	b.SourceCIDR = "10.0.0.0/16"
	b.Priority = 200

	if !shadows(a, b) {
		t.Fatalf("expected /8 (higher priority) to shadow /16")
	}
	if shadows(b, a) {
		t.Fatalf("lower priority /16 must not shadow /8")
	}
}

func TestShadowDifferentActionNoShadow(t *testing.T) {
	a := repository.RuleRow{
		ID:         uuid.New(),
		SourceCIDR: "10.0.0.0/8",
		DestCIDR:   "0.0.0.0/0",
		Protocol:   model.ProtocolAny,
		PortStart:  0,
		PortEnd:    65535,
		Action:     model.ActionAllow,
		Priority:   100,
	}
	b := a
	b.ID = uuid.New()
	b.SourceCIDR = "10.0.0.0/16"
	b.Priority = 200
	b.Action = model.ActionDeny

	if shadows(a, b) {
		t.Fatalf("different action should not shadow")
	}
}

func TestCIDRContains(t *testing.T) {
	if !cidrContains("10.0.0.0/8", "10.0.0.0/16") {
		t.Fatalf("expected /8 to contain /16")
	}
	if cidrContains("10.0.0.0/16", "10.0.0.0/8") {
		t.Fatalf("/16 must not contain /8")
	}
	// Same prefix length does not count as containment here.
	if !cidrContains("10.0.0.0/16", "10.0.0.0/16") {
		t.Fatalf("equal prefixes should self-contain")
	}
}
