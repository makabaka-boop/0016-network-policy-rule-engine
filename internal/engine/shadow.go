package engine

import (
	"math/big"
	"net/netip"
	"sort"

	"github.com/example/network-policy-rule-engine/internal/model"
)

// AddrRange represents a contiguous inclusive range of IP addresses as an
// unsigned 128-bit integer. IPv4 addresses are normalized to their 16-byte
// (v4-mapped) representation so that both address families share one ordering.
type AddrRange struct {
	Lo *big.Int
	Hi *big.Int
}

// CIDRRange returns the inclusive IP address range covered by cidr. It
// supports both IPv4 and IPv6 prefixes.
func CIDRRange(cidr string) (AddrRange, error) {
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		return AddrRange{}, err
	}
	addr := prefix.Masked().Addr()
	bits := addr.BitLen()
	hostBits := bits - prefix.Bits()
	lo := addrAsInt(addr)
	mask := new(big.Int)
	if hostBits > 0 {
		mask.Lsh(big.NewInt(1), uint(hostBits))
		mask.Sub(mask, big.NewInt(1))
	}
	hi := new(big.Int).Add(lo, mask)
	return AddrRange{Lo: lo, Hi: hi}, nil
}

func addrAsInt(a netip.Addr) *big.Int {
	b := a.As16()
	return new(big.Int).SetBytes(b[:])
}

// RangesCover reports whether the union of cover fully contains target.
// Ranges are treated as inclusive [Lo, Hi] intervals that may abut but must
// otherwise be contiguous to form coverage.
func RangesCover(target AddrRange, cover []AddrRange) bool {
	if len(cover) == 0 {
		return false
	}
	sorted := make([]AddrRange, len(cover))
	copy(sorted, cover)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].Lo.Cmp(sorted[j].Lo) < 0
	})

	// curHi tracks the highest address we have covered so far, starting just
	// before the target lower bound.
	curHi := new(big.Int).Sub(target.Lo, big.NewInt(1))
	for _, r := range sorted {
		if r.Lo.Cmp(target.Lo) < 0 {
			// Clip ranges that start before the target to the target start.
			if r.Hi.Cmp(target.Lo) >= 0 {
				if r.Hi.Cmp(curHi) > 0 {
					curHi.Set(r.Hi)
				}
			}
			continue
		}
		// There is a gap between what we have covered and this range.
		if r.Lo.Cmp(new(big.Int).Add(curHi, big.NewInt(1))) > 0 {
			return false
		}
		if r.Hi.Cmp(curHi) > 0 {
			curHi.Set(r.Hi)
		}
		if curHi.Cmp(target.Hi) >= 0 {
			return true
		}
	}
	return curHi.Cmp(target.Hi) >= 0
}

// ShadowRule is the normalized view of a rule used for shadow analysis.
// It mirrors the matching dimensions without depending on the repository
// layer, keeping the engine a pure, database-free package.
type ShadowRule struct {
	SourceCIDR string
	DestCIDR   string
	Protocol   model.Protocol
	PortStart  int
	PortEnd    int
	Action     model.Action
	Priority   int
}

// UnionShadow reports whether target (a lower priority rule) is fully covered
// by the union of multiple higher priority rules in covering. Coverage is
// computed per dimension: source CIDR, dest CIDR and port range must each be
// fully covered by the set of covering rules that share target's action and
// match target's protocol. This detects "joint" shadows where a broad policy
// is decomposed into several narrower higher-priority fragments.
func UnionShadow(target ShadowRule, covering []ShadowRule) bool {
	var candidates []ShadowRule
	for _, c := range covering {
		if c.Priority >= target.Priority {
			continue
		}
		if c.Action != target.Action {
			continue
		}
		if !unionProtocolMatches(c.Protocol, target.Protocol) {
			continue
		}
		candidates = append(candidates, c)
	}
	if len(candidates) == 0 {
		return false
	}

	return unionCover(target.SourceCIDR, candidates, func(r ShadowRule) string { return r.SourceCIDR }) &&
		unionCover(target.DestCIDR, candidates, func(r ShadowRule) string { return r.DestCIDR }) &&
		unionPortCover(target, candidates)
}

func unionProtocolMatches(rule, target model.Protocol) bool {
	return rule == model.ProtocolAny || rule == target
}

func unionCover(target string, candidates []ShadowRule, pick func(ShadowRule) string) bool {
	t, err := CIDRRange(target)
	if err != nil {
		return false
	}
	var rs []AddrRange
	for _, c := range candidates {
		r, err := CIDRRange(pick(c))
		if err != nil {
			continue
		}
		rs = append(rs, r)
	}
	return RangesCover(t, rs)
}

func unionPortCover(target ShadowRule, candidates []ShadowRule) bool {
	// Merge port intervals and test target's [PortStart, PortEnd] coverage.
	type seg struct{ lo, hi int }
	var segs []seg
	for _, c := range candidates {
		segs = append(segs, seg{lo: c.PortStart, hi: c.PortEnd})
	}
	sort.Slice(segs, func(i, j int) bool { return segs[i].lo < segs[j].lo })
	cur := target.PortStart - 1
	for _, s := range segs {
		if s.lo > cur+1 {
			return false
		}
		if s.hi > cur {
			cur = s.hi
		}
		if cur >= target.PortEnd {
			return true
		}
	}
	return cur >= target.PortEnd
}
