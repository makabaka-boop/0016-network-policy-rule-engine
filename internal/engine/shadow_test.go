package engine

import (
	"testing"

	"github.com/example/network-policy-rule-engine/internal/model"
)

func TestCIDRRange(t *testing.T) {
	r, err := CIDRRange("10.0.0.0/24")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	lo := r.Lo.Int64()
	hi := r.Hi.Int64()
	if hi-lo != 255 {
		t.Fatalf("expected 256 addresses, got range %d..%d", lo, hi)
	}

	// A /32 has a single address.
	r32, err := CIDRRange("10.0.0.1/32")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r32.Lo.Cmp(r32.Hi) != 0 {
		t.Fatalf("expected single-address range")
	}
}

func TestRangesCover(t *testing.T) {
	target, _ := CIDRRange("10.0.0.0/24")
	cover := []AddrRange{
		mustRange(t, "10.0.0.0/25"),
		mustRange(t, "10.0.0.128/25"),
	}
	if !RangesCover(target, cover) {
		t.Fatalf("expected /25 + /25 to cover /24")
	}

	partial := []AddrRange{mustRange(t, "10.0.0.0/25")}
	if RangesCover(target, partial) {
		t.Fatalf("expected /25 alone not to cover /24")
	}
}

func TestUnionShadow(t *testing.T) {
	// A broad /8 rule (priority 300, ALLOW) should be covered by the union of two
	// higher-priority /16 rules.
	target := ShadowRule{
		SourceCIDR: "10.0.0.0/8",
		DestCIDR:   "0.0.0.0/0",
		Protocol:   model.ProtocolTCP,
		PortStart:  0,
		PortEnd:    65535,
		Action:     model.ActionAllow,
		Priority:   300,
	}
	covering := []ShadowRule{
		{SourceCIDR: "10.0.0.0/16", DestCIDR: "0.0.0.0/0", Protocol: model.ProtocolTCP, PortStart: 0, PortEnd: 65535, Action: model.ActionAllow, Priority: 200},
		{SourceCIDR: "10.128.0.0/16", DestCIDR: "0.0.0.0/0", Protocol: model.ProtocolTCP, PortStart: 0, PortEnd: 65535, Action: model.ActionAllow, Priority: 201},
	}
	// Two /16s do not cover the whole /8, so this should be false.
	if UnionShadow(target, covering) {
		t.Fatalf("two /16s should not cover a full /8")
	}

	// A /8 split into two /9s does cover the whole /8.
	covering9 := []ShadowRule{
		{SourceCIDR: "10.0.0.0/9", DestCIDR: "0.0.0.0/0", Protocol: model.ProtocolTCP, PortStart: 0, PortEnd: 65535, Action: model.ActionAllow, Priority: 200},
		{SourceCIDR: "10.128.0.0/9", DestCIDR: "0.0.0.0/0", Protocol: model.ProtocolTCP, PortStart: 0, PortEnd: 65535, Action: model.ActionAllow, Priority: 201},
	}
	if !UnionShadow(target, covering9) {
		t.Fatalf("two /9s should cover a full /8")
	}

	// Different action should not shadow.
	denyTarget := target
	denyTarget.Action = model.ActionDeny
	if UnionShadow(denyTarget, covering9) {
		t.Fatalf("mismatched action should not shadow")
	}
}

func mustRange(t *testing.T, cidr string) AddrRange {
	t.Helper()
	r, err := CIDRRange(cidr)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	return r
}
