package keyring

import (
	"context"
	"slices"
	"strings"

	"github.com/watertreestar/authz-sdk/sdkerr"
)

const CapabilitySchemaVersion uint32 = 1

type Operation string

const (
	OperationSign     Operation = "sign"
	OperationVerify   Operation = "verify"
	OperationGenerate Operation = "generate"
	OperationActivate Operation = "activate"
	OperationRetire   Operation = "retire"
	OperationRevoke   Operation = "revoke"
)

// ProviderCapabilities is a versioned, non-secret declaration. It lets a host
// fail configuration before asking a KMS/HSM/Vault adapter to perform an
// unsupported algorithm or lifecycle operation.
type ProviderCapabilities struct {
	SchemaVersion   uint32      `json:"schema_version"`
	ProviderID      string      `json:"provider_id"`
	ProviderVersion string      `json:"provider_version"`
	Algorithms      []Algorithm `json:"algorithms"`
	Operations      []Operation `json:"operations"`
	HardwareBacked  bool        `json:"hardware_backed"`
}

type CapabilityProvider interface {
	KeyProviderCapabilities(context.Context) (ProviderCapabilities, error)
}

func (c ProviderCapabilities) Validate() error {
	if c.SchemaVersion != CapabilitySchemaVersion || !validCapabilityID(c.ProviderID) || !validCapabilityID(c.ProviderVersion) || len(c.Algorithms) == 0 || len(c.Operations) == 0 {
		return sdkerr.ErrInvalidConfiguration
	}
	algorithms := make(map[Algorithm]struct{}, len(c.Algorithms))
	for _, algorithm := range c.Algorithms {
		if algorithm != AlgorithmEdDSA && algorithm != AlgorithmRS256 {
			return sdkerr.ErrInvalidConfiguration
		}
		if _, duplicate := algorithms[algorithm]; duplicate {
			return sdkerr.ErrInvalidConfiguration
		}
		algorithms[algorithm] = struct{}{}
	}
	operations := make(map[Operation]struct{}, len(c.Operations))
	for _, operation := range c.Operations {
		if !validOperation(operation) {
			return sdkerr.ErrInvalidConfiguration
		}
		if _, duplicate := operations[operation]; duplicate {
			return sdkerr.ErrInvalidConfiguration
		}
		operations[operation] = struct{}{}
	}
	return nil
}

func (c ProviderCapabilities) Supports(algorithm Algorithm, operations ...Operation) bool {
	if c.Validate() != nil || !slices.Contains(c.Algorithms, algorithm) {
		return false
	}
	for _, operation := range operations {
		if !slices.Contains(c.Operations, operation) {
			return false
		}
	}
	return true
}

func validOperation(value Operation) bool {
	switch value {
	case OperationSign, OperationVerify, OperationGenerate, OperationActivate, OperationRetire, OperationRevoke:
		return true
	default:
		return false
	}
}

func validCapabilityID(value string) bool {
	trimmed := strings.TrimSpace(value)
	return value == trimmed && value != "" && len(value) <= 256 && !strings.ContainsAny(value, "\x00\r\n")
}
