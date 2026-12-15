// Licensed under the Apache-2.0 license

package verification

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"errors"
	"hash"
	"testing"

	"github.com/chipsalliance/caliptra-dpe/verification/client"
)

// TestDeriveContext tests calling DeriveContext with different arguments.
func TestDeriveContext(d client.TestDPEInstance, c client.DPEClient, t *testing.T) {
	var resp *client.DeriveContextResp

	simulation := false
	handle := getInitialContextHandle(d, c, t, simulation)
	defer func() {
		c.DestroyContext(handle)
	}()

	// Get digest size
	profile, err := client.GetTransportProfile(d)
	if err != nil {
		t.Fatalf("Could not get profile: %v", err)
	}

	digestLen := profile.GetDigestSize()

	// Child context handle returned will be the default context handle when MakeDefault flag is set
	if resp, err = c.DeriveContext(handle, make([]byte, digestLen), client.MakeDefault, 0, 0); err != nil {
		t.Errorf("[ERROR]: Error while creating child context handle: %s", err)
	}
	handle = &resp.NewContextHandle
	if resp.NewContextHandle != client.DefaultContextHandle {
		t.Fatalf("[FATAL]: Incorrect handle. Should return %v, but returned %v", client.DefaultContextHandle, *handle)
	}

	// When there is already a default handle, setting MakeDefault and RetainParentContext will cause error
	// because there cannot be default *and* non-default handles in a locality
	if _, err = c.DeriveContext(handle, make([]byte, digestLen), client.MakeDefault|client.RetainParentContext, 0, 0); err == nil {
		t.Errorf("[ERROR]: Should return %q, but returned no error", client.StatusInvalidArgument)
	} else if !errors.Is(err, client.StatusInvalidArgument) {
		t.Errorf("[ERROR]: Incorrect error type. Should return %q, but returned %q", client.StatusInvalidArgument, err)
	}

	// Retain parent should fail because parent handle is a default handle
	// and child handle will be a non-default handle.
	// Default and non-default handle cannot coexist in same locality.
	if _, err = c.DeriveContext(handle, make([]byte, digestLen), client.RetainParentContext, 0, 0); err == nil {
		t.Errorf("[ERROR]: Should return %q, but returned no error", client.StatusInvalidArgument)
	} else if !errors.Is(err, client.StatusInvalidArgument) {
		t.Errorf("[ERROR]: Incorrect error type. Should return %q, but returned %q", client.StatusInvalidArgument, err)
	}

	// Child context handle should be a random handle when MakeDefault flag is NOT used
	if resp, err = c.DeriveContext(handle, make([]byte, digestLen), 0, 0, 0); err != nil {
		t.Errorf("[ERROR]: Error while creating child context handle: %s", err)
	}
	handle = &resp.NewContextHandle
	if resp.NewContextHandle == client.DefaultContextHandle {
		t.Fatalf("[FATAL]: Incorrect handle. Should return non-default handle, but returned %v", *handle)
	}

	// Now, there is no default handle, setting RetainParentContext flag should succeed
	if resp, err = c.DeriveContext(handle, make([]byte, digestLen), client.RetainParentContext, 0, 0); err != nil {
		t.Errorf("[ERROR]: Error while making child context handle as default handle: %s", err)
	}
	handle = &resp.NewContextHandle
}

// TestDeriveContextCdiExport tests calling DeriveContext with CdiExport flag set.
func TestDeriveContextCdiExport(d client.TestDPEInstance, c client.DPEClient, t *testing.T) {
	var resp *client.DeriveContextResp

	simulation := false
	handle := getInitialContextHandle(d, c, t, simulation)

	profile, err := client.GetTransportProfile(d)
	if err != nil {
		t.Fatalf("Could not get profile: %v", err)
	}
	digestLen := profile.GetDigestSize()
	resp, err = c.DeriveContext(handle, make([]byte, digestLen), client.CdiExport|client.CreateCertificate|client.RetainParentContext, 0, 0)
	if err != nil {
		t.Fatalf("[ERROR]: Error while exporting CdiExport: %s", err)
	}

	if resp.ExportedCdi == client.ExportedCdi(bytes.Repeat([]byte{0x0}, 32)) {
		t.Fatalf("[FATAL]: Expected ExportedCdi field to be set but was %v", resp.ExportedCdi)
	}
	if resp.NewContextHandle != client.ContextHandle(bytes.Repeat([]byte{0xFF}, 16)) {
		t.Fatalf("[FATAL]: Expected invalid NewContextHandle field but it was set to %v", resp.NewContextHandle)
	}
	if resp.ParentContextHandle == client.ContextHandle(bytes.Repeat([]byte{0xFF}, 16)) {
		t.Fatalf("[FATAL]: Expected valid ParentContextHandle field but it was set to %v", resp.ParentContextHandle)
	}
	if resp.CertificateSize == 0 {
		t.Fatalf("[FATAL]: Expected CertificateSize to be set but was set to %v", resp.CertificateSize)
	}

	// Check whether certificate is correctly encoded.
	if _, err := x509.ParseCertificate(resp.NewCertificate); err != nil {
		t.Fatalf("[FATAL]: Could not parse certificate using crypto/x509: %v", err)
	}
	leafCert := checkCertificateStructure(t, resp.NewCertificate)

	certChainBytes, err := c.GetCertificateChain()
	certChain := checkCertificateChain(t, certChainBytes)
	if err != nil {
		t.Fatalf("[FATAL]: Could not get Certificate Chain: %v", err)
	}

	// Check all extensions
	isCritical := d.GetSupport().DpeInstanceMarkDiceExtensionsCritical
	checkCertificateExtension(t, leafCert.Extensions, nil, nil, true, certChain[len(certChain)-1].SubjectKeyId, true, isCritical)

	// Ensure full certificate chain has valid signatures
	// This also checks certificate lifetime, signatures as part of cert chain validation
	validateLeafCertChain(t, certChain, leafCert, profile)
}

// TestDeriveContextDisallowedChildCdiExport tests calling DeriveContext with CdiExport flag set but the parent
// never set the AllowNewContextToExport flag.
func TestDeriveContextDisallowedChildCdiExport(d client.TestDPEInstance, c client.DPEClient, t *testing.T) {
	simulation := false
	handle := getInitialContextHandle(d, c, t, simulation)
	defer func() {
		c.DestroyContext(handle)
	}()

	profile, err := client.GetTransportProfile(d)
	if err != nil {
		t.Fatalf("Could not get profile: %v", err)
	}
	digestLen := profile.GetDigestSize()
	res, err := c.DeriveContext(handle, make([]byte, digestLen), 0, 0, 0)
	if err != nil {
		t.Fatalf("[ERROR]: Error while making default: %s", err)
	}

	_, err = c.DeriveContext(&res.NewContextHandle, make([]byte, digestLen), client.CdiExport|client.CreateCertificate, 0, 0)
	if err == nil {
		t.Fatalf("[ERROR]: Expected error when exporting CDI: %s", err)
	}
}

// TestDeriveContextAllowedChildCdiExport tests calling DeriveContext with CdiExport flag set and the parent
// set the AllowNewContextToExport flag.
func TestDeriveContextAllowedChildCdiExport(d client.TestDPEInstance, c client.DPEClient, t *testing.T) {
	simulation := false
	handle := getInitialContextHandle(d, c, t, simulation)

	profile, err := client.GetTransportProfile(d)
	if err != nil {
		t.Fatalf("Could not get profile: %v", err)
	}
	digestLen := profile.GetDigestSize()
	res, err := c.DeriveContext(handle, make([]byte, digestLen), client.AllowNewContextToExport, 0, 0)
	if err != nil {
		t.Fatalf("[ERROR]: Error while making default: %s", err)
	}

	resp, err := c.DeriveContext(&res.NewContextHandle, make([]byte, digestLen), client.CdiExport|client.CreateCertificate, 0, 0)
	if err != nil {
		t.Fatalf("[ERROR]: Expected error when exporting CDI: %s", err)
	}

	if err != nil {
		t.Fatalf("[ERROR]: Error while exporting CdiExport: %s", err)
	}

	if resp.ExportedCdi == client.ExportedCdi(bytes.Repeat([]byte{0x0}, 32)) {
		t.Fatalf("[FATAL]: Expected ExportedCdi field to be set but was %v", resp.ExportedCdi)
	}
	if resp.NewContextHandle != client.ContextHandle(bytes.Repeat([]byte{0xFF}, 16)) {
		t.Fatalf("[FATAL]: Expected invalid NewContextHandle field but it was set to %v", resp.NewContextHandle)
	}
	if resp.ParentContextHandle != client.ContextHandle(bytes.Repeat([]byte{0xFF}, 16)) {
		t.Fatalf("[FATAL]: Expected invalid ParentContextHandle field but it was set to %v", resp.ParentContextHandle)
	}
	if resp.CertificateSize == 0 {
		t.Fatalf("[FATAL]: Expected CertificateSize to be set but was set to %v", resp.CertificateSize)
	}

	// Check whether certificate is correctly encoded.
	if _, err := x509.ParseCertificate(resp.NewCertificate); err != nil {
		t.Fatalf("[FATAL]: Could not parse certificate using crypto/x509: %v", err)
	}
	leafCert := checkCertificateStructure(t, resp.NewCertificate)

	certChainBytes, err := c.GetCertificateChain()
	certChain := checkCertificateChain(t, certChainBytes)
	if err != nil {
		t.Fatalf("[FATAL]: Could not get Certificate Chain: %v", err)
	}

	// Check all extensions
	isCritical := d.GetSupport().DpeInstanceMarkDiceExtensionsCritical
	checkCertificateExtension(t, leafCert.Extensions, nil, nil, true, certChain[len(certChain)-1].SubjectKeyId, true, isCritical)

	// Ensure full certificate chain has valid signatures
	// This also checks certificate lifetime, signatures as part of cert chain validation
	validateLeafCertChain(t, certChain, leafCert, profile)
}

// TestChangeLocality validates DerivedChild command with ChangeLocality flag.
func TestChangeLocality(d client.TestDPEInstance, c client.DPEClient, t *testing.T) {
	if !d.HasLocalityControl() {
		t.Skip("WARNING: DPE target does not have control over locality. Skipping this test...")
	}

	var resp *client.DeriveContextResp
	simulation := false
	handle := getInitialContextHandle(d, c, t, simulation)
	// Clean up contexts
	defer func() {
		err := c.DestroyContext(handle)
		if err != nil {
			t.Errorf("[ERROR]: Error while cleaning contexts, this may cause failure in subsequent tests: %s", err)
		}
	}()

	// Get digest size
	profile, err := client.GetTransportProfile(d)
	if err != nil {
		t.Fatalf("Could not get profile: %v", err)
	}

	digestLen := profile.GetDigestSize()
	currentLocality := d.GetLocality()
	otherLocality := currentLocality + 1

	// Create child context in other locality
	if resp, err = c.DeriveContext(handle, make([]byte, digestLen), client.ChangeLocality, 0, otherLocality); err != nil {
		t.Fatalf("[ERROR]: Error while creating child context handle in other locality: %s", err)
	}
	handle = &resp.NewContextHandle

	// Revert to same locality from other locality
	prevLocality := currentLocality
	d.SetLocality(otherLocality)

	if resp, err = c.DeriveContext(handle, make([]byte, digestLen), client.ChangeLocality, 0, prevLocality); err != nil {
		t.Fatalf("[FATAL]: Error while creating child context handle in previous locality: %s", err)
	}
	handle = &resp.NewContextHandle
	d.SetLocality(prevLocality)
}

// TestInternalInputFlags checks whether the DeriveContext input flags - InternalDiceInfo, InternalInputInfo are supported
// while creating child contexts when these features are supported in DPE profile.
func TestInternalInputFlags(d client.TestDPEInstance, c client.DPEClient, t *testing.T) {
	var resp *client.DeriveContextResp
	simulation := false
	handle := getInitialContextHandle(d, c, t, simulation)
	defer func() {
		c.DestroyContext(handle)
	}()

	// Get digest size
	profile, err := client.GetTransportProfile(d)
	if err != nil {
		t.Fatalf("Could not get profile: %v", err)
	}

	digestLen := profile.GetDigestSize()
	// Internal input flags
	if d.GetSupport().InternalDice {
		if resp, err = c.DeriveContext(handle, make([]byte, digestLen), client.DeriveContextFlags(client.InternalInputDice), 0, 0); err != nil {
			t.Errorf("[ERROR]: Error while making child context handle as default handle: %s", err)
		}
		handle = &resp.NewContextHandle
	} else {
		t.Skip("[WARNING]: Profile has no support for \"InternalInputDice\" flag. Skipping the validation for this flag...")
	}

	if d.GetSupport().InternalInfo {
		if resp, err = c.DeriveContext(handle, make([]byte, digestLen), client.DeriveContextFlags(client.InternalInputInfo), 0, 0); err != nil {
			t.Errorf("[ERROR]: Error while making child context handle as default handle: %s", err)
		}
		handle = &resp.NewContextHandle
	} else {
		t.Skip("[WARNING]: Profile has no support for \"InternalInputInfo\" flag. Skipping the validation for this flag...")
	}
}

// TestPrivilegesEscalation checks the privilege escalation of child
// When commands try to make use of features that are unsupported by child context, they fail.
func TestPrivilegesEscalation(d client.TestDPEInstance, c client.DPEClient, t *testing.T) {
	var err error
	simulation := false
	handle := getInitialContextHandle(d, c, t, simulation)

	// Get digest size
	profile, err := client.GetTransportProfile(d)
	if err != nil {
		t.Fatalf("Could not get profile: %v", err)
	}

	digestLen := profile.GetDigestSize()

	// Create a child TCI node with no special privileges
	resp, err := c.DeriveContext(handle,
		make([]byte, digestLen),
		client.DeriveContextFlags(0),
		0, 0)
	if err != nil {
		t.Fatalf("[FATAL]: Error encountered in getting child context: %v", err)
	}
	handle = &resp.NewContextHandle

	// Adding new privileges to child that parent does NOT possess will cause failure
	_, err = c.DeriveContext(handle,
		make([]byte, digestLen),
		client.DeriveContextFlags(client.InputAllowX509),
		0, 0)
	if err == nil {
		t.Errorf("[ERROR]: Should return %q, but returned no error", client.StatusInvalidArgument)
	} else if !errors.Is(err, client.StatusInvalidArgument) {
		t.Errorf("[ERROR]: Incorrect error type. Should return %q, but returned %q", client.StatusInvalidArgument, err)
	}

	// Similarly, when commands like CertifyKey try to make use of features/flags that are unsupported
	// by child context, it will fail.
	if _, err = c.CertifyKey(handle, make([]byte, digestLen), client.CertifyKeyX509, 0); err == nil {
		t.Errorf("[ERROR]: Should return %q, but returned no error", client.StatusInvalidArgument)
	} else if !errors.Is(err, client.StatusInvalidArgument) {
		t.Errorf("[ERROR]: Incorrect error type. Should return %q, but returned %q", client.StatusInvalidArgument, err)
	}
}

// TestMaxTCIs Checks whether the number of derived contexts (TCI nodes) are limited by MAX_TCI_NODES attribute of the profile
func TestMaxTCIs(d client.TestDPEInstance, c client.DPEClient, t *testing.T) {
	var resp *client.DeriveContextResp

	simulation := false
	handle := getInitialContextHandle(d, c, t, simulation)
	defer func() { c.DestroyContext(handle) }()

	// Get digest size
	profile, err := client.GetTransportProfile(d)
	if err != nil {
		t.Fatalf("Could not get profile: %v", err)
	}
	digestSize := profile.GetDigestSize()

	// Get Max TCI count
	maxTciCount := int(d.GetMaxTciNodes())
	allowedTciCount := maxTciCount - 1 // since, a TCI node is already auto-initialized
	for i := 0; i < allowedTciCount; i++ {
		resp, err = c.DeriveContext(handle, make([]byte, digestSize), client.InputAllowX509, 0, 0)
		if err != nil {
			t.Fatalf("[FATAL]: Error encountered in executing derive child: %v", err)
		}
		handle = &resp.NewContextHandle
	}

	// Make sure cert fits in CertifyKeyResponse
	// Similarly, when commands like CertifyKey try to make use of features/flags that are unsupported
	// by child context, it will fail.
	digestLen := profile.GetDigestSize()
	cert, err := c.CertifyKey(handle, make([]byte, digestLen), client.CertifyKeyX509, 0)
	if err != nil {
		t.Fatalf("[FATAL]; CertifyKey failed with error %v", err)
	}

	handle = &cert.Handle

	t.Logf("Cert size = %d\n", len(cert.Certificate))

	if _, err = x509.ParseCertificate(cert.Certificate); err != nil {
		t.Fatalf("[FATAL]: Could not parse certificate: %v", err)
	}

	// Exceed the Max TCI node count limit
	_, err = c.DeriveContext(handle, make([]byte, digestSize), 0, 0, 0)
	if err == nil {
		t.Fatalf("[FATAL]: Should return %q, but returned no error", client.StatusMaxTCIs)
	} else if !errors.Is(err, client.StatusMaxTCIs) {
		t.Fatalf("[FATAL]: Incorrect error type. Should return %q, but returned %q", client.StatusMaxTCIs, err)
	}
}

// TestDeriveContextSimulation tests calling DeriveContext in simulation context
func TestDeriveContextSimulation(d client.TestDPEInstance, c client.DPEClient, t *testing.T) {
	if !d.HasLocalityControl() {
		t.Skip("WARNING: DPE target does not have control over locality, DeriveContext in Simulation mode cannot be tested without this support. Skipping this test...")
	}
	var resp *client.DeriveContextResp

	simulation := true
	handle := getInitialContextHandle(d, c, t, simulation)
	defer func() {
		c.DestroyContext(handle)
	}()

	// Get digest size
	profile, err := client.GetTransportProfile(d)
	if err != nil {
		t.Fatalf("Could not get profile: %v", err)
	}

	digestLen := profile.GetDigestSize()
	locality := d.GetLocality()

	// MakeDefault should fail because parent handle is a non-default handle
	// and child handle will be a default handle.
	// Default and non-default handle cannot coexist in same locality.
	if _, err = c.DeriveContext(handle, make([]byte, digestLen), client.MakeDefault, 0, 0); err == nil {
		t.Errorf("[ERROR]: Should return %q, but returned no error", client.StatusInvalidArgument)
	} else if !errors.Is(err, client.StatusInvalidArgument) {
		t.Errorf("[ERROR]: Incorrect error type. Should return %q, but returned %q", client.StatusInvalidArgument, err)
	}

	// Make default child context in other locality
	childCtx, err := c.DeriveContext(handle,
		make([]byte, digestLen),
		client.DeriveContextFlags(client.ChangeLocality|client.RetainParentContext|client.MakeDefault),
		0,
		locality+1) // Switch locality to derive child context from Simulation context

	if err != nil {
		t.Fatalf("[FATAL]: Error while creating child handle: %s", err)
	}

	handle = &childCtx.NewContextHandle
	parentHandle := &childCtx.ParentContextHandle

	// Clean up parent context
	defer func() {
		err := c.DestroyContext(parentHandle)
		if err != nil {
			t.Errorf("[ERROR]: Error while cleaning contexts, this may cause failure in subsequent tests: %s", err)
		}
	}()

	d.SetLocality(locality + 1)

	defer func() {
		// Clean up contexts after test
		err := c.DestroyContext(handle)
		if err != nil {
			t.Errorf("[ERROR]: Error while cleaning up derived context, this may cause failure in subsequent tests: %s", err)
		}
		// Revert locality for other tests
		d.SetLocality(locality)
	}()

	// Retain parent should fail because parent handle is a default handle
	// and child handle will be a non-default handle.
	// Default and non-default handle cannot coexist in same locality.
	if _, err = c.DeriveContext(handle, make([]byte, digestLen), client.RetainParentContext, 0, 0); err == nil {
		t.Errorf("[ERROR]: Should return %q, but returned no error", client.StatusInvalidArgument)
	} else if !errors.Is(err, client.StatusInvalidArgument) {
		t.Errorf("[ERROR]: Incorrect error type. Should return %q, but returned %q", client.StatusInvalidArgument, err)
	}

	// Setting RetainParentContext flag should not invalidate the parent handle
	if resp, err = c.DeriveContext(handle, make([]byte, digestLen), client.RetainParentContext, 0, 0); err != nil {
		t.Fatalf("[FATAL]: Error while making child context and retaining parent handle %s", err)
	}
	handle = &resp.NewContextHandle
}

// TestDeriveContextRecursive checks whether the DeriveContext command updates the current TCI
// and cumulative TCI when the recursive flag is set.
func TestDeriveContextRecursive(d client.TestDPEInstance, c client.DPEClient, t *testing.T) {
	var err error
	useSimulation := false // To indicate that simulation context is not used

	// Get default context handle
	handle := getInitialContextHandle(d, c, t, useSimulation)

	// Get digest size
	profile, err := client.GetTransportProfile(d)
	if err != nil {
		t.Fatalf("[FATAL]: Could not get profile: %v", err)
	}
	digestLen := profile.GetDigestSize()

	tciValue := make([]byte, digestLen)
	for i := range tciValue {
		tciValue[i] = byte(i)
	}

	// The auto-init root context does not carry AllowRecursive (recursive TCI updates
	// are opt-in). Derive a child with AllowRecursive so it can be recursively updated.
	childResp, err := c.DeriveContext(handle, make([]byte, digestLen),
		client.DeriveContextFlags(client.AllowRecursive|client.InputAllowX509), 0, 0)
	if err != nil {
		t.Fatalf("[FATAL]: Could not create child context with AllowRecursive: %v", err)
	}
	childHandle := &childResp.NewContextHandle

	childHandle, tcbInfo, err := getTcbInfoForHandle(d, c, childHandle)
	if err != nil {
		t.Fatal(err)
	}
	lastCumulative := tcbInfo.IntegrityRegisters[0].RegisterDigests[0].Digest

	// Set current TCI value by recursively updating the child.
	resp, err := c.DeriveContext(childHandle,
		tciValue,
		client.DeriveContextFlags(client.Recursive),
		0, 0)
	if err != nil {
		t.Fatalf("[FATAL]: Could not set TCI value: %v", err)
	}
	childHandle = &resp.NewContextHandle

	// Check current and cumulative measurement by CertifyKey
	expectedCumulative := computeExpectedCumulative(lastCumulative, tciValue)
	verifyMeasurements(d, c, t, &childHandle, tciValue, expectedCumulative)
}

// TestDeriveContextRecursiveOnDerivedContexts tests the DeriveContext command with
// the recursive flag on derived child contexts.
func TestDeriveContextRecursiveOnDerivedContexts(d client.TestDPEInstance, c client.DPEClient, t *testing.T) {
	useSimulation := false // To indicate that simulation context is not used

	// Get default context handle
	handle := getInitialContextHandle(d, c, t, useSimulation)

	// Get digest size
	profile, err := client.GetTransportProfile(d)
	if err != nil {
		t.Fatalf("[FATAL]: Could not get profile: %v", err)
	}
	digestLen := profile.GetDigestSize()

	// Initialize TCI inputs
	tciValue := make([]byte, digestLen)
	for i := range tciValue {
		tciValue[i] = byte(i + 1)
	}

	extendTciValue := make([]byte, digestLen)
	for i := range extendTciValue {
		extendTciValue[i] = byte(i + 2)
	}

	// Preserve parent context to restore for subsequent tests.
	parentHandle, err := c.RotateContextHandle(handle, client.RotateContextHandleFlags(0))
	if err != nil {
		t.Errorf("[ERROR]: Error while rotating parent context handle, this may cause failure in subsequent tests: %s", err)
	}

	// Change parent back to default context
	defer func() {
		_, err = c.RotateContextHandle(parentHandle, client.RotateContextHandleFlags(client.TargetIsDefault))
		if err != nil {
			t.Errorf("[ERROR]: Error while restoring parent context handle as default context handle, this may cause failure in subsequent tests: %s", err)
		}
	}()

	// DeriveContext with input data, tag it and check TCI_CUMULATIVE
	childCtx, err := c.DeriveContext(parentHandle, tciValue, client.DeriveContextFlags(client.RetainParentContext|client.InputAllowX509|client.AllowRecursive), 0, 0)
	if err != nil {
		t.Fatalf("[FATAL]: Error while creating default child handle in default context: %s", err)
	}

	childHandle := &childCtx.NewContextHandle
	parentHandle = &childCtx.ParentContextHandle

	// Clean up contexts
	defer func() {
		err := c.DestroyContext(childHandle)
		if err != nil {
			t.Errorf("[ERROR]: Error while cleaning up derived context, this may cause failure in subsequent tests: %s", err)
		}
	}()

	childHandle, childTcbInfo, err := getTcbInfoForHandle(d, c, childHandle)
	if err != nil {
		t.Fatalf("[FATAL]: Could not get TcbInfo: %v", err)
	}

	if !bytes.Equal(childTcbInfo.Fwids[0].Digest, tciValue) {
		t.Errorf("[ERROR]: Got current TCI %x, expected %x", childTcbInfo.Fwids[0].Digest, tciValue)
	}

	// Check TCI_CUMULATIVE after creating child context
	wantCumulativeTCI := computeExpectedCumulative(make([]byte, digestLen), childTcbInfo.Fwids[0].Digest)
	if !bytes.Equal(childTcbInfo.IntegrityRegisters[0].RegisterDigests[0].Digest, wantCumulativeTCI) {
		t.Errorf("[ERROR]: Child node's cumulative TCI %x, expected %x", childTcbInfo.IntegrityRegisters[0].RegisterDigests[0].Digest, wantCumulativeTCI)
	}

	// Set current TCI value
	lastCumulative := childTcbInfo.IntegrityRegisters[0].RegisterDigests[0].Digest
	resp, err := c.DeriveContext(childHandle,
		extendTciValue,
		client.DeriveContextFlags(client.Recursive),
		0, 0)
	if err != nil {
		t.Fatalf("[FATAL]: Could not set TCI value: %v", err)
	}
	childHandle = &resp.NewContextHandle

	childHandle, childTcbInfo, err = getTcbInfoForHandle(d, c, childHandle)
	if err != nil {
		t.Fatalf("[FATAL]: Could not get TcbInfo: %v", err)
	}

	if !bytes.Equal(childTcbInfo.Fwids[0].Digest, extendTciValue) {
		t.Errorf("[ERROR]: Got current TCI %x, expected %x", childTcbInfo.Fwids[0].Digest, extendTciValue)
	}

	wantCumulativeTCI = computeExpectedCumulative(lastCumulative, extendTciValue)
	if !bytes.Equal(childTcbInfo.IntegrityRegisters[0].RegisterDigests[0].Digest, wantCumulativeTCI) {
		t.Errorf("[ERROR]: Child node's cumulative TCI %x, expected %x", childTcbInfo.IntegrityRegisters[0].RegisterDigests[0].Digest, wantCumulativeTCI)
	}
}

func computeExpectedCumulative(lastCumulative []byte, tciValue []byte) []byte {
	var hasher hash.Hash
	digestLen := len(lastCumulative)
	if digestLen == 32 {
		hasher = sha256.New()
	} else if digestLen == 48 {
		hasher = sha512.New384()
	}
	hasher.Write(lastCumulative)
	hasher.Write(tciValue)
	return hasher.Sum(nil)
}

func verifyMeasurements(d client.TestDPEInstance, c client.DPEClient, t *testing.T, handle **client.ContextHandle, expectedCurrent []byte, expectedCumulative []byte) {
	newHandle, tcbInfo, err := getTcbInfoForHandle(d, c, *handle)
	if err != nil {
		t.Fatal(err)
	}
	// Update the caller's handle to the rotated value returned by CertifyKey.
	*handle = newHandle

	// Check that the last TcbInfo current/cumulative are as expected
	current := tcbInfo.Fwids[0].Digest
	cumulative := tcbInfo.IntegrityRegisters[0].RegisterDigests[0].Digest
	if !bytes.Equal(current, expectedCurrent) {
		t.Errorf("[ERROR]: Unexpected TCI_CURRENT digest, want %v but got %v", expectedCurrent, current)
	}

	if !bytes.Equal(cumulative, expectedCumulative) {
		t.Errorf("[ERROR]: Unexpected cumulative TCI value, want %v but got %v", expectedCumulative, cumulative)
	}
}

// TestDeriveContextInputTypeUniqueness checks that DeriveContext rejects creating two
// children of the same parent with the same INPUT_TYPE (tci_type).
func TestDeriveContextInputTypeUniqueness(d client.TestDPEInstance, c client.DPEClient, t *testing.T) {
	simulation := false
	handle := getInitialContextHandle(d, c, t, simulation)

	profile, err := client.GetTransportProfile(d)
	if err != nil {
		t.Fatalf("[FATAL]: Could not get profile: %v", err)
	}
	digestLen := profile.GetDigestSize()

	// RetainParentContext requires the parent to be a non-default handle (default and
	// non-default contexts cannot coexist in the same locality). Rotate the auto-init
	// default handle to a non-default handle first.
	rotatedHandle, err := c.RotateContextHandle(handle, client.RotateContextHandleFlags(0))
	if err != nil {
		t.Fatalf("[FATAL]: Could not rotate default handle: %v", err)
	}
	handle = rotatedHandle
	defer func() {
		_, err = c.RotateContextHandle(handle, client.RotateContextHandleFlags(client.TargetIsDefault))
		if err != nil {
			t.Errorf("[ERROR]: Error restoring default context handle: %v", err)
		}
	}()

	const tciType uint32 = 0xABCD1234

	// Create the first child with tciType
	resp, err := c.DeriveContext(handle, make([]byte, digestLen), client.RetainParentContext, tciType, 0)
	if err != nil {
		t.Fatalf("[FATAL]: DeriveContext (first child) failed: %v", err)
	}
	childHandle := &resp.NewContextHandle
	handle = &resp.ParentContextHandle
	defer c.DestroyContext(childHandle)

	// Attempting to create a second child with the same tciType under the same parent must fail.
	_, err = c.DeriveContext(handle, make([]byte, digestLen), client.RetainParentContext, tciType, 0)
	if err == nil {
		t.Errorf("[ERROR]: DeriveContext should return %q when INPUT_TYPE is not unique, but returned no error", client.StatusInvalidArgument)
	} else if !errors.Is(err, client.StatusInvalidArgument) {
		t.Errorf("[ERROR]: Incorrect error type. Should return %q, but returned %q", client.StatusInvalidArgument, err)
	}

	// A different tciType must succeed.
	const differentTciType uint32 = 0xDEADBEEF
	resp2, err := c.DeriveContext(handle, make([]byte, digestLen), client.RetainParentContext, differentTciType, 0)
	if err != nil {
		t.Errorf("[ERROR]: DeriveContext with a different INPUT_TYPE should succeed, but failed: %v", err)
	} else {
		// Track the rotated parent handle so the restore defer uses the correct value.
		handle = &resp2.ParentContextHandle
		c.DestroyContext(&resp2.NewContextHandle)
	}
}

// TestDeriveContextAllowRecursive checks that DeriveContext with the Recursive flag is only
// permitted on contexts that were created with the AllowRecursive flag.
func TestDeriveContextAllowRecursive(d client.TestDPEInstance, c client.DPEClient, t *testing.T) {
	simulation := false
	handle := getInitialContextHandle(d, c, t, simulation)

	profile, err := client.GetTransportProfile(d)
	if err != nil {
		t.Fatalf("[FATAL]: Could not get profile: %v", err)
	}
	digestLen := profile.GetDigestSize()

	// RetainParentContext requires the parent to be a non-default handle (default and
	// non-default contexts cannot coexist in the same locality). Rotate the auto-init
	// default handle to a non-default handle first.
	rotatedHandle, err := c.RotateContextHandle(handle, client.RotateContextHandleFlags(0))
	if err != nil {
		t.Fatalf("[FATAL]: Could not rotate default handle: %v", err)
	}
	handle = rotatedHandle
	defer func() {
		_, err = c.RotateContextHandle(handle, client.RotateContextHandleFlags(client.TargetIsDefault))
		if err != nil {
			t.Errorf("[ERROR]: Error restoring default context handle: %v", err)
		}
	}()

	// --- Child WITHOUT AllowRecursive ---
	// Create child without AllowRecursive; recursive update must be rejected.
	respNoAllow, err := c.DeriveContext(handle, make([]byte, digestLen), client.RetainParentContext, 0x00000001, 0)
	if err != nil {
		t.Fatalf("[FATAL]: DeriveContext (no AllowRecursive) failed: %v", err)
	}
	childNoAllow := &respNoAllow.NewContextHandle
	handle = &respNoAllow.ParentContextHandle
	defer c.DestroyContext(childNoAllow)

	_, err = c.DeriveContext(childNoAllow, make([]byte, digestLen), client.Recursive, 0x00000001, 0)
	if err == nil {
		t.Errorf("[ERROR]: Recursive update on a context without AllowRecursive should return %q, but returned no error", client.StatusInvalidArgument)
	} else if !errors.Is(err, client.StatusInvalidArgument) {
		t.Errorf("[ERROR]: Incorrect error type. Should return %q, but returned %q", client.StatusInvalidArgument, err)
	}

	// --- Child WITH AllowRecursive ---
	// Create child with AllowRecursive; recursive update must succeed.
	respWithAllow, err := c.DeriveContext(handle, make([]byte, digestLen), client.RetainParentContext|client.AllowRecursive, 0x00000002, 0)
	if err != nil {
		t.Fatalf("[FATAL]: DeriveContext (with AllowRecursive) failed: %v", err)
	}
	childWithAllow := &respWithAllow.NewContextHandle
	handle = &respWithAllow.ParentContextHandle
	defer c.DestroyContext(childWithAllow)

	resp, err := c.DeriveContext(childWithAllow, make([]byte, digestLen), client.Recursive, 0x00000002, 0)
	if err != nil {
		t.Errorf("[ERROR]: Recursive update on a context with AllowRecursive should succeed, but failed: %v", err)
	} else {
		*childWithAllow = resp.NewContextHandle
	}

	// --- AllowRecursive and Recursive together must be rejected ---
	_, err = c.DeriveContext(childWithAllow, make([]byte, digestLen), client.AllowRecursive|client.Recursive, 0x00000002, 0)
	if err == nil {
		t.Errorf("[ERROR]: Setting AllowRecursive and Recursive together should return %q, but returned no error", client.StatusInvalidArgument)
	} else if !errors.Is(err, client.StatusInvalidArgument) {
		t.Errorf("[ERROR]: Incorrect error type. Should return %q, but returned %q", client.StatusInvalidArgument, err)
	}
}

// TestUpdateContextMeasurement checks the UpdateContextMeasurement vendor command:
// it must update a child context's TCI using the parent handle as authorization,
// even when the child does not have AllowRecursive set.
func TestUpdateContextMeasurement(d client.TestDPEInstance, c client.DPEClient, t *testing.T) {
	simulation := false
	handle := getInitialContextHandle(d, c, t, simulation)

	profile, err := client.GetTransportProfile(d)
	if err != nil {
		t.Fatalf("[FATAL]: Could not get profile: %v", err)
	}
	digestLen := profile.GetDigestSize()

	// RetainParentContext requires the parent to be a non-default handle (default and
	// non-default contexts cannot coexist in the same locality). Rotate the auto-init
	// default handle to a non-default handle first.
	rotatedHandle, err := c.RotateContextHandle(handle, client.RotateContextHandleFlags(0))
	if err != nil {
		t.Fatalf("[FATAL]: Could not rotate default handle: %v", err)
	}
	handle = rotatedHandle

	// Register the restore-to-default defer FIRST so it runs LAST (LIFO). The child
	// must be destroyed before the parent can be restored to the default handle
	// (RotateContextHandle with TargetIsDefault rejects if non-default siblings exist
	// in the same locality).
	var currentParentHandle *client.ContextHandle
	defer func() {
		if currentParentHandle != nil {
			_, err = c.RotateContextHandle(currentParentHandle, client.RotateContextHandleFlags(client.TargetIsDefault))
			if err != nil {
				t.Errorf("[ERROR]: Error restoring default context handle: %v", err)
			}
		}
	}()

	tciValue := make([]byte, digestLen)
	for i := range tciValue {
		tciValue[i] = byte(i + 1)
	}
	updateValue := make([]byte, digestLen)
	for i := range updateValue {
		updateValue[i] = byte(i + 100)
	}

	const tciType uint32 = 0x12345678

	// Create a child context WITHOUT AllowRecursive.
	resp, err := c.DeriveContext(handle, tciValue, client.RetainParentContext|client.InputAllowX509, tciType, 0)
	if err != nil {
		t.Fatalf("[FATAL]: DeriveContext failed: %v", err)
	}
	childHandle := &resp.NewContextHandle
	currentParentHandle = &resp.ParentContextHandle
	defer func() { c.DestroyContext(childHandle) }() // use closure so childHandle is read when defer runs

	// Record cumulative TCI before the update.
	childHandle, tcbInfoBefore, err := getTcbInfoForHandle(d, c, childHandle)
	if err != nil {
		t.Fatalf("[FATAL]: Could not get TcbInfo before update: %v", err)
	}
	cumulativeBefore := tcbInfoBefore.IntegrityRegisters[0].RegisterDigests[0].Digest

	// UpdateContextMeasurement must succeed even though AllowRecursive was not set.
	const updatedSvn uint32 = 5
	ucmResp, err := c.UpdateContextMeasurement(currentParentHandle, updateValue, tciType, updatedSvn)
	if err != nil {
		t.Fatalf("[FATAL]: UpdateContextMeasurement failed: %v", err)
	}

	// Update handles to the rotated values.
	*childHandle = ucmResp.NewContextHandle
	*currentParentHandle = ucmResp.NewParentContextHandle

	// Verify the child's TCI was updated correctly.
	expectedCumulative := computeExpectedCumulative(cumulativeBefore, updateValue)
	verifyMeasurements(d, c, t, &childHandle, updateValue, expectedCumulative)

	// The SVN supplied by the parent must be reported in TcbInfo.
	childHandle, tcbInfoAfter, err := getTcbInfoForHandle(d, c, childHandle)
	if err != nil {
		t.Fatalf("[FATAL]: Could not get TcbInfo after update: %v", err)
	}
	if tcbInfoAfter.SVN != int(updatedSvn) {
		t.Errorf("[ERROR]: TcbInfo SVN after update is %d, want %d", tcbInfoAfter.SVN, updatedSvn)
	}

	// --- Error cases ---

	// Null parent handle must be rejected.
	nullHandle := client.DefaultContextHandle
	_, err = c.UpdateContextMeasurement(&nullHandle, updateValue, tciType, 0)
	if err == nil {
		t.Errorf("[ERROR]: UpdateContextMeasurement with null parent handle should return %q, but returned no error", client.StatusInvalidArgument)
	} else if !errors.Is(err, client.StatusInvalidArgument) {
		t.Errorf("[ERROR]: Incorrect error type for null parent. Should return %q, but returned %q", client.StatusInvalidArgument, err)
	}

	// Non-existent tciType must be rejected.
	_, err = c.UpdateContextMeasurement(currentParentHandle, updateValue, 0xDEADBEEF, 0)
	if err == nil {
		t.Errorf("[ERROR]: UpdateContextMeasurement with non-existent INPUT_TYPE should return %q, but returned no error", client.StatusInvalidArgument)
	} else if !errors.Is(err, client.StatusInvalidArgument) {
		t.Errorf("[ERROR]: Incorrect error type for missing INPUT_TYPE. Should return %q, but returned %q", client.StatusInvalidArgument, err)
	}
}
