package keyring

import "testing"

func TestProviderCapabilities(t *testing.T) {
	capabilities := ProviderCapabilities{SchemaVersion: CapabilitySchemaVersion, ProviderID: "host-kms", ProviderVersion: "v2", Algorithms: []Algorithm{AlgorithmEdDSA}, Operations: []Operation{OperationSign, OperationVerify}, HardwareBacked: true}
	if err := capabilities.Validate(); err != nil || !capabilities.Supports(AlgorithmEdDSA, OperationSign) || capabilities.Supports(AlgorithmRS256, OperationSign) || capabilities.Supports(AlgorithmEdDSA, OperationGenerate) {
		t.Fatalf("capabilities=%#v err=%v", capabilities, err)
	}
	capabilities.Operations = append(capabilities.Operations, OperationSign)
	if err := capabilities.Validate(); err == nil {
		t.Fatal("duplicate operation accepted")
	}
}
