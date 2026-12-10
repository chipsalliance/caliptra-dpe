// Licensed under the Apache-2.0 license

// Package verification provides verification tests for implementations of the DPE iRoT profile.
package verification

import (
	"testing"

	"github.com/chipsalliance/caliptra-dpe/verification/client"
)

// DpeTestFunc is the function template that a DPE test case must implement
type DpeTestFunc func(d client.TestDPEInstance, c client.DPEClient, t *testing.T)

// TestCase is metadata for a DPE test case
type TestCase struct {
	Name          string
	Run           DpeTestFunc
	SupportNeeded []string
}

// TestTarget is a client.TestDPEInstance and corresponding list of test cases to run
// against that target.
type TestTarget struct {
	Name      string
	D         client.TestDPEInstance
	TestCases []TestCase
}

// InitializeContextTestCase tests InitializeContext
var InitializeContextTestCase = TestCase{
	"InitializeContext", TestInitializeContext, []string{},
}

// InitializeContextSimulationTestCase tests InitializeContext in simulation mode
var InitializeContextSimulationTestCase = TestCase{
	"InitializeContextSimulation", TestInitializeSimulation, []string{"Simulation"},
}

// CertifyKeyTestCase tests CertifyKey
var CertifyKeyTestCase = TestCase{
	"CertifyKey", TestCertifyKey, []string{"AutoInit", "X509"},
}

// CertifyKeyCsrTestCase tests CertifyKey with type = CSR
var CertifyKeyCsrTestCase = TestCase{
	"CertifyKeyCsr", TestCertifyKeyCsr, []string{"AutoInit", "Csr"},
}

// CertifyKeySimulationTestCase tests CertifyKey on Simulation mode contexts
var CertifyKeySimulationTestCase = TestCase{
	"CertifyKeySimulation", TestCertifyKeySimulation, []string{"AutoInit", "Simulation", "X509"},
}

// GetCertificateChainTestCase tests GetCertificateChain
var GetCertificateChainTestCase = TestCase{
	"GetCertificateChain", TestGetCertificateChain, []string{"AutoInit", "X509"},
}

// GetProfileTestCase tests GetProfile
var GetProfileTestCase = TestCase{
	"GetProfile", TestGetProfile, []string{},
}

// InvalidHandleTestCase tests various commands with invalid context handles
var InvalidHandleTestCase = TestCase{
	"CheckInvalidHandle", TestInvalidHandle, []string{"Simulation", "RotateContext"},
}

// WrongLocalityTestCase tests various commands with invalid localities
var WrongLocalityTestCase = TestCase{
	"CheckWrongLocality", TestWrongLocality, []string{"AutoInit", "RotateContext"},
}

// UnsupportedCommand tests calling unsupported commands
var UnsupportedCommand = TestCase{
	"CheckSupportForCommand", TestUnsupportedCommand, []string{"AutoInit"},
}

// UnsupportedCommandFlag tests calling unsupported commands flags
var UnsupportedCommandFlag = TestCase{
	"CheckSupportForCommandFlag", TestUnsupportedCommandFlag, []string{"AutoInit", "RotateContext"},
}

// RotateContextTestCase tests RotateContext
var RotateContextTestCase = TestCase{
	"RotateContextHandle", TestRotateContextHandle, []string{"AutoInit", "RotateContext"},
}

// RotateContextSimulationTestCase tests RotateContext with Simulation contexts
var RotateContextSimulationTestCase = TestCase{
	"RotateContextHandleSimulation", TestRotateContextHandleSimulation, []string{"Simulation", "RotateContext"},
}

// SignAsymmetricTestCase tests Sign
var SignAsymmetricTestCase = TestCase{
	"Sign", TestAsymmetricSigning, []string{"AutoInit", "X509"},
}

// SignRawTestCase tests Sign in raw mode
var SignRawTestCase = TestCase{
	"SignRaw", TestSignRawMode, []string{"AutoInit", "X509"},
}

// SignRawConsistencyWithNormalMuTestCase tests Sign in raw mode vs external mu
var SignRawConsistencyWithNormalMuTestCase = TestCase{
	"SignRawConsistencyWithNormalMu", TestSignRawConsistencyWithNormalMu, []string{"AutoInit", "X509"},
}

// SignRawWithContextTestCase tests Sign in raw mode with FIPS 204 context
var SignRawWithContextTestCase = TestCase{
	"SignRawWithContext", TestSignRawWithContext, []string{"AutoInit", "X509"},
}

// SignSimulationTestCase tests Sign with Simulation contexts
var SignSimulationTestCase = TestCase{
	"SignSimulation", TestSignSimulation, []string{"Simulation"},
}

// TpmPolicySigningTestCase tests using DPE to satisfy TPM PolicySigned
var TpmPolicySigningTestCase = TestCase{
	"TPMPolicySigning", TestTpmPolicySigning, []string{"AutoInit", "X509"},
}

// DeriveContextTestCase tests DeriveContext
var DeriveContextTestCase = TestCase{
	"DeriveContext", TestDeriveContext, []string{"AutoInit", "RetainParentContext"},
}

// TestDeriveContextCdiExportTestCase tests DeriveContext
var TestDeriveContextCdiExportTestCase = TestCase{
	"DeriveContextCdiExport", TestDeriveContextCdiExport, []string{"CdiExport"},
}

// TestDeriveContextDisallowedChildCdiExportTestCase tests DeriveContext
var TestDeriveContextDisallowedChildCdiExportTestCase = TestCase{
	"DeriveContextCdiExportDisallowedChild", TestDeriveContextDisallowedChildCdiExport, []string{"CdiExport"},
}

// TestDeriveContextAllowedChildCdiExportTestCase tests DeriveContext
var TestDeriveContextAllowedChildCdiExportTestCase = TestCase{
	"DeriveContextCdiExportAllowedChild", TestDeriveContextAllowedChildCdiExport, []string{"CdiExport"},
}

// DeriveContextSimulationTestCase tests DeriveContext with Simulation contexts
var DeriveContextSimulationTestCase = TestCase{
	"DeriveContextSimulation", TestDeriveContextSimulation, []string{"AutoInit", "Simulation", "X509", "InternalDice", "InternalInfo", "RetainParentContext"},
}

// DeriveContextMaxTCIsTestCase checks whether the number of derived contexts is limited by MAX_TCI_NODES attribute of the profile
var DeriveContextMaxTCIsTestCase = TestCase{
	"DeriveContext_MaxTCIs", TestMaxTCIs, []string{"AutoInit", "X509"},
}

// DeriveContextLocalityTestCase tests DerivedContext with the ChangeLocality flag.
var DeriveContextLocalityTestCase = TestCase{
	"DeriveContext_ChangeLocality", TestChangeLocality, []string{"AutoInit"},
}

// DeriveContextPrivilegeEscalationTestCase tests that commands trying to use features that are unsupported by child context fail.
var DeriveContextPrivilegeEscalationTestCase = TestCase{
	"DeriveContext_PrivilegeEscalation", TestPrivilegesEscalation, []string{"AutoInit", "X509"},
}

// DeriveContextInputFlagsTestCase tests DeriveContext with the input flags InternalDiceInfo and InternalInputInfo.
var DeriveContextInputFlagsTestCase = TestCase{
	"DeriveContext_InputFlagsSupport", TestInternalInputFlags, []string{"AutoInit", "InternalDice", "InternalInfo"},
}

// DeriveContextRecursiveTestCase tests DeriveContext with the Recursive input flag
var DeriveContextRecursiveTestCase = TestCase{
	"DeriveContext_Recursive", TestDeriveContextRecursive, []string{"AutoInit", "Recursive", "X509"},
}

// DeriveContextRecursiveOnDerivedContextsTestCase tests DeriveContext with the Recursive input flag on derived contexts
var DeriveContextRecursiveOnDerivedContextsTestCase = TestCase{
	"DeriveContext_RecursiveOnDerivedContexts", TestDeriveContextRecursiveOnDerivedContexts, []string{"AutoInit", "Recursive", "RetainParentContext", "X509", "RotateContext"},
}

// DeriveContextAllowRecursiveTestCase tests that Recursive updates are only allowed when AllowRecursive was set during DeriveContext
var DeriveContextAllowRecursiveTestCase = TestCase{
	"DeriveContext_AllowRecursive", TestDeriveContextAllowRecursive, []string{"AutoInit", "Recursive", "RetainParentContext", "RotateContext"},
}

// DeriveContextInputTypeUniquenessTestCase tests that INPUT_TYPE (tci_type) must be unique among children of the same parent
var DeriveContextInputTypeUniquenessTestCase = TestCase{
	"DeriveContext_InputTypeUniqueness", TestDeriveContextInputTypeUniqueness, []string{"AutoInit", "RetainParentContext", "RotateContext"},
}

// UpdateContextMeasurementTestCase tests the UpdateContextMeasurement vendor command
var UpdateContextMeasurementTestCase = TestCase{
	"UpdateContextMeasurement", TestUpdateContextMeasurement, []string{"AutoInit", "RetainParentContext", "X509", "RotateContext", "Recursive"},
}

// CertifyStableKeyTestCase tests the CertifyStableKey vendor command
var CertifyStableKeyTestCase = TestCase{
	"CertifyStableKey", TestCertifyStableKey, []string{"AutoInit", "X509", "StableIdentity"},
}

// SignStableKeyTestCase tests the SignStableKey vendor command
var SignStableKeyTestCase = TestCase{
	"SignStableKey", TestSignStableKey, []string{"AutoInit", "X509", "StableIdentity"},
}

// StableKeyArgumentsTestCase tests the argument checks of the stable key vendor commands
var StableKeyArgumentsTestCase = TestCase{
	"StableKeyArguments", TestStableKeyArguments, []string{"AutoInit", "X509", "StableIdentity"},
}

// StableKeyUnsupportedTestCase tests the stable key vendor commands on a target that does not support them
var StableKeyUnsupportedTestCase = TestCase{
	"StableKeyUnsupported", TestStableKeyUnsupported, []string{"AutoInit", "X509"},
}

// StableKeyIndependentOfMeasurementsTestCase tests that the stable key does not depend on measurements
var StableKeyIndependentOfMeasurementsTestCase = TestCase{
	"StableKeyIndependentOfMeasurements", TestStableKeyIndependentOfMeasurements, []string{"AutoInit", "RetainParentContext", "X509", "RotateContext", "Recursive", "StableIdentity"},
}

// AllTestCases contains all DPE test cases
var AllTestCases = []TestCase{
	CertifyKeyTestCase,
	CertifyKeyCsrTestCase,
	CertifyKeySimulationTestCase,
	GetCertificateChainTestCase,
	TpmPolicySigningTestCase,
	RotateContextTestCase,
	RotateContextSimulationTestCase,
	SignAsymmetricTestCase,
	SignRawTestCase,
	SignRawConsistencyWithNormalMuTestCase,
	SignRawWithContextTestCase,
	SignSimulationTestCase,
	GetProfileTestCase,
	InitializeContextTestCase,
	InitializeContextSimulationTestCase,
	InvalidHandleTestCase,
	WrongLocalityTestCase,
	TestDeriveContextCdiExportTestCase,
	TestDeriveContextDisallowedChildCdiExportTestCase,
}

// IrreversibleTestCases contains test cases that are not reversible.
var IrreversibleTestCases = []TestCase{
	DeriveContextTestCase,
	DeriveContextLocalityTestCase,
	DeriveContextPrivilegeEscalationTestCase,
	DeriveContextMaxTCIsTestCase,
	DeriveContextRecursiveTestCase,
	DeriveContextRecursiveOnDerivedContextsTestCase,
	DeriveContextAllowRecursiveTestCase,
	DeriveContextInputTypeUniquenessTestCase,
	UpdateContextMeasurementTestCase,
	StableKeyIndependentOfMeasurementsTestCase,
}

// RunTargetTestCases runs all test cases for target
func RunTargetTestCases(target TestTarget, t *testing.T) {
	// This needs to be in a separate function to make sure it is powered off before running the
	// next target. This is particularly important for the simulator because it can attach to an
	// old instance if the was not closed yet.
	if target.D.HasPowerControl() {
		err := target.D.PowerOn()
		if err != nil {
			t.Fatalf("Could not power on the target: %v", err)
		}
		defer target.D.PowerOff()
	}

	profile, err := client.GetTransportProfile(target.D)
	if err != nil {
		t.Fatalf("Could not get profile: %v", err)
	}

	c, err := client.NewClient(target.D, profile)
	if err != nil {
		t.Fatalf("Could not initialize client: %v", err)
	}

	for _, test := range target.TestCases {
		t.Run(target.Name+"-"+test.Name, func(t *testing.T) {
			if !client.HasSupportNeeded(target.D, test.SupportNeeded) {
				t.Skipf("Warning: Target does not have required support, skipping test.")
			}

			test.Run(target.D, c, t)
		})
	}
}
