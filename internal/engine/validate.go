package engine

import (
	"net"

	"github.com/example/network-policy-rule-engine/internal/model"
)

// ValidationError carries a machine-readable error code.
type ValidationError struct {
	Code    string
	Message string
}

func (e *ValidationError) Error() string { return e.Message }

// ValidateRule validates a single rule's CIDR, ports, protocol and priority.
func ValidateRule(in RuleInput) error {
	srcIP, srcNet, err := net.ParseCIDR(in.SourceCIDR)
	if err != nil {
		return &ValidationError{Code: "INVALID_CIDR", Message: "invalid source_cidr: " + in.SourceCIDR}
	}
	dstIP, dstNet, err := net.ParseCIDR(in.DestCIDR)
	if err != nil {
		return &ValidationError{Code: "INVALID_CIDR", Message: "invalid dest_cidr: " + in.DestCIDR}
	}
	_ = srcIP
	_ = dstIP
	if isIPv4(srcNet) != isIPv4(dstNet) {
		return &ValidationError{Code: "CIDR_VERSION_MISMATCH", Message: "source and dest CIDR must share the same IP version"}
	}
	if err := validateProtocol(in.Protocol); err != nil {
		return err
	}
	if err := validatePorts(in.Protocol, in.PortStart, in.PortEnd); err != nil {
		return err
	}
	if in.Priority < 1 || in.Priority > 65535 {
		return &ValidationError{Code: "INVALID_PRIORITY", Message: "priority must be between 1 and 65535"}
	}
	if in.Action != model.ActionAllow && in.Action != model.ActionDeny {
		return &ValidationError{Code: "INVALID_ACTION", Message: "action must be ALLOW or DENY"}
	}
	return nil
}

func validateProtocol(p model.Protocol) error {
	switch p {
	case model.ProtocolTCP, model.ProtocolUDP, model.ProtocolICMP, model.ProtocolAny:
		return nil
	default:
		return &ValidationError{Code: "INVALID_PROTOCOL", Message: "unsupported protocol: " + string(p)}
	}
}

func validatePorts(p model.Protocol, start, end int) error {
	if start < 0 || start > 65535 || end < 0 || end > 65535 {
		return &ValidationError{Code: "INVALID_PORT", Message: "ports must be between 0 and 65535"}
	}
	if start > end {
		return &ValidationError{Code: "INVALID_PORT_RANGE", Message: "port_start must be <= port_end"}
	}
	if (p == model.ProtocolICMP || p == model.ProtocolAny) && (start != 0 || end != 65535) {
		return &ValidationError{Code: "INVALID_PORT_RANGE", Message: "ICMP/ANY rules must use port range 0-65535"}
	}
	return nil
}

func isIPv4(n *net.IPNet) bool {
	return n.IP.To4() != nil
}
