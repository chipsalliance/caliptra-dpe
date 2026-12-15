// Licensed under the Apache-2.0 license

package verification

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"errors"
	"math/big"
	"testing"

	"github.com/chipsalliance/caliptra-dpe/verification/client"
)

func sequentialBytes(n int, start byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = start + byte(i)
	}
	return b
}

func expectStatus(t *testing.T, what string, err error, want client.Status) {
	t.Helper()
	if err == nil {
		t.Errorf("[ERROR]: %s should return %q, but returned no error", what, want)
	} else if !errors.Is(err, want) {
		t.Errorf("[ERROR]: %s should return %q, but returned %q", what, want, err)
	}
}

// TestCertifyStableKey checks that CertifyStableKey returns a valid X.509 certificate for a key
// that is deterministic and differs from the key CertifyKey derives from the measurements.
func TestCertifyStableKey(d client.TestDPEInstance, c client.DPEClient, t *testing.T) {
	handle := getInitialContextHandle(d, c, t, false)
	profile, err := client.GetTransportProfile(d)
	if err != nil {
		t.Fatalf("[FATAL]: Could not get profile: %v", err)
	}
	label := sequentialBytes(profile.GetDigestSize(), 0)

	stable, err := c.CertifyStableKey(handle, label, client.CertifyKeyX509, nil)
	if err != nil {
		t.Fatalf("[FATAL]: Could not CertifyStableKey: %v", err)
	}
	checkCertifyKeyRespHandle(client.CertifiedKey{Handle: stable.Handle}, t, handle)
	handle = &stable.Handle

	cert := checkCertificateStructure(t, stable.Certificate)
	checkPubKey(t, profile, cert.PublicKey, *stable)

	again, err := c.CertifyStableKey(handle, label, client.CertifyKeyX509, nil)
	if err != nil {
		t.Fatalf("[FATAL]: Could not CertifyStableKey a second time: %v", err)
	}
	handle = &again.Handle
	if !bytes.Equal(stable.Pub.X, again.Pub.X) || !bytes.Equal(stable.Pub.Y, again.Pub.Y) {
		t.Errorf("[ERROR]: CertifyStableKey must derive the same key every time")
	}

	otherLabel := sequentialBytes(profile.GetDigestSize(), 100)
	differentLabel, err := c.CertifyStableKey(handle, otherLabel, client.CertifyKeyX509, nil)
	if err != nil {
		t.Fatalf("[FATAL]: Could not CertifyStableKey with a different label: %v", err)
	}
	handle = &differentLabel.Handle
	if bytes.Equal(stable.Pub.X, differentLabel.Pub.X) && bytes.Equal(stable.Pub.Y, differentLabel.Pub.Y) {
		t.Errorf("[ERROR]: CertifyStableKey must derive a different key for a different label")
	}

	dice, err := c.CertifyKey(handle, label, client.CertifyKeyX509, client.CertifyKeyFlags(0))
	if err != nil {
		t.Fatalf("[FATAL]: Could not CertifyKey: %v", err)
	}
	if bytes.Equal(stable.Pub.X, dice.Pub.X) && bytes.Equal(stable.Pub.Y, dice.Pub.Y) {
		t.Errorf("[ERROR]: CertifyStableKey must not derive the same key as CertifyKey")
	}
}

// TestSignStableKey checks that SignStableKey signs with the key certified by CertifyStableKey.
func TestSignStableKey(d client.TestDPEInstance, c client.DPEClient, t *testing.T) {
	handle := getInitialContextHandle(d, c, t, false)
	profile, err := client.GetTransportProfile(d)
	if err != nil {
		t.Fatalf("[FATAL]: Could not get profile: %v", err)
	}
	label := sequentialBytes(profile.GetDigestSize(), 0)
	msg := sequentialBytes(profile.GetSignDataSize(), 0)

	certified, err := c.CertifyStableKey(handle, label, client.CertifyKeyX509, nil)
	if err != nil {
		t.Fatalf("[FATAL]: Could not CertifyStableKey: %v", err)
	}
	handle = &certified.Handle

	tbs := msg
	if profile == client.ProfileMldsa87 {
		tbs = client.CalculateExternalMu(msg, certified.Pub.X)
	}

	signed, err := c.SignStableKey(handle, label, client.SignFlags(0), tbs, nil)
	if err != nil {
		t.Fatalf("[FATAL]: Could not SignStableKey: %v", err)
	}

	if profile == client.ProfileMldsa87 {
		pk, err := mldsa.NewPublicKey(mldsa.MLDSA87(), certified.Pub.X)
		if err != nil {
			t.Fatalf("[FATAL]: Failed to parse ML-DSA public key: %v", err)
		}
		if err := mldsa.Verify(pk, msg, signed.Signature, nil); err != nil {
			t.Errorf("[ERROR]: ML-DSA signature verification failed: %v", err)
		}
		return
	}

	curve := elliptic.P256()
	if profile.GetDigestSize() == 48 {
		curve = elliptic.P384()
	}
	pub := ecdsa.PublicKey{
		Curve: curve,
		X:     new(big.Int).SetBytes(certified.Pub.X),
		Y:     new(big.Int).SetBytes(certified.Pub.Y),
	}
	r := new(big.Int).SetBytes(signed.SignatureR)
	s := new(big.Int).SetBytes(signed.SignatureS)
	if !ecdsa.Verify(&pub, tbs, r, s) {
		t.Errorf("[ERROR]: SignStableKey signature does not verify with the CertifyStableKey public key")
	}
}

// TestStableKeyArguments checks how CertifyStableKey and SignStableKey reject invalid arguments.
func TestStableKeyArguments(d client.TestDPEInstance, c client.DPEClient, t *testing.T) {
	handle := getInitialContextHandle(d, c, t, false)
	profile, err := client.GetTransportProfile(d)
	if err != nil {
		t.Fatalf("[FATAL]: Could not get profile: %v", err)
	}
	label := sequentialBytes(profile.GetDigestSize(), 0)
	tbs := sequentialBytes(profile.GetSignDataSize(), 0)

	one := []client.SvnOverride{{TciType: 0, StableSvn: 0}}
	tooMany := make([]client.SvnOverride, client.MaxSvnOverrides+1)

	// SVN overrides are not supported by this implementation.
	_, err = c.CertifyStableKey(handle, label, client.CertifyKeyX509, one)
	expectStatus(t, "CertifyStableKey with an SVN override", err, client.StatusArgumentNotSupported)
	_, err = c.SignStableKey(handle, label, client.SignFlags(0), tbs, one)
	expectStatus(t, "SignStableKey with an SVN override", err, client.StatusArgumentNotSupported)

	_, err = c.CertifyStableKey(handle, label, client.CertifyKeyX509, tooMany)
	expectStatus(t, "CertifyStableKey with SVN_OVERRIDE_COUNT > MAX_SVN_OVERRIDES", err, client.StatusInvalidArgument)
	_, err = c.SignStableKey(handle, label, client.SignFlags(0), tbs, tooMany)
	expectStatus(t, "SignStableKey with SVN_OVERRIDE_COUNT > MAX_SVN_OVERRIDES", err, client.StatusInvalidArgument)

	// CertifyStableKey only returns X.509 certificates.
	_, err = c.CertifyStableKey(handle, label, client.CertifyKeyCsr, nil)
	expectStatus(t, "CertifyStableKey with CERT_FORMAT_CSR", err, client.StatusInvalidArgument)

	// A rejected command must leave the context usable.
	if _, err := c.CertifyStableKey(handle, label, client.CertifyKeyX509, nil); err != nil {
		t.Errorf("[ERROR]: CertifyStableKey failed after rejected commands: %v", err)
	}
}

// TestStableKeyUnsupported checks that both commands are rejected when stable identity is not supported.
func TestStableKeyUnsupported(d client.TestDPEInstance, c client.DPEClient, t *testing.T) {
	handle := getInitialContextHandle(d, c, t, false)
	profile, err := client.GetTransportProfile(d)
	if err != nil {
		t.Fatalf("[FATAL]: Could not get profile: %v", err)
	}
	label := sequentialBytes(profile.GetDigestSize(), 0)
	tbs := sequentialBytes(profile.GetSignDataSize(), 0)

	_, err = c.CertifyStableKey(handle, label, client.CertifyKeyX509, nil)
	expectStatus(t, "CertifyStableKey without stable identity support", err, client.StatusArgumentNotSupported)
	_, err = c.SignStableKey(handle, label, client.SignFlags(0), tbs, nil)
	expectStatus(t, "SignStableKey without stable identity support", err, client.StatusArgumentNotSupported)
}

// TestStableKeyIndependentOfMeasurements checks that the stable key depends on the type of each
// node in the Context TCB but not on its measurements, unlike the key from CertifyKey.
func TestStableKeyIndependentOfMeasurements(d client.TestDPEInstance, c client.DPEClient, t *testing.T) {
	handle := getInitialContextHandle(d, c, t, false)
	profile, err := client.GetTransportProfile(d)
	if err != nil {
		t.Fatalf("[FATAL]: Could not get profile: %v", err)
	}
	digestLen := profile.GetDigestSize()
	label := sequentialBytes(digestLen, 0)

	// Rotate the default handle so that the parent can be retained.
	parentHandle, err := c.RotateContextHandle(handle, client.RotateContextHandleFlags(0))
	if err != nil {
		t.Fatalf("[FATAL]: Could not rotate default handle: %v", err)
	}
	defer func() {
		if _, err := c.RotateContextHandle(parentHandle, client.RotateContextHandleFlags(client.TargetIsDefault)); err != nil {
			t.Errorf("[ERROR]: Error restoring default context handle: %v", err)
		}
	}()

	const typeA uint32 = 0x11111111
	const typeB uint32 = 0x22222222
	measurement := sequentialBytes(digestLen, 1)
	update := sequentialBytes(digestLen, 100)

	derive := func(tciType uint32) *client.ContextHandle {
		resp, err := c.DeriveContext(parentHandle, measurement, client.RetainParentContext|client.InputAllowX509, tciType, 0)
		if err != nil {
			t.Fatalf("[FATAL]: DeriveContext failed: %v", err)
		}
		parentHandle = &resp.ParentContextHandle
		child := resp.NewContextHandle
		return &child
	}
	stableKey := func(child *client.ContextHandle) *client.CertifiedKey {
		key, err := c.CertifyStableKey(child, label, client.CertifyKeyX509, nil)
		if err != nil {
			t.Fatalf("[FATAL]: CertifyStableKey failed: %v", err)
		}
		*child = key.Handle
		return key
	}
	diceKey := func(child *client.ContextHandle) *client.CertifiedKey {
		key, err := c.CertifyKey(child, label, client.CertifyKeyX509, client.CertifyKeyFlags(0))
		if err != nil {
			t.Fatalf("[FATAL]: CertifyKey failed: %v", err)
		}
		*child = key.Handle
		return key
	}
	samePub := func(a, b *client.CertifiedKey) bool {
		return bytes.Equal(a.Pub.X, b.Pub.X) && bytes.Equal(a.Pub.Y, b.Pub.Y)
	}

	childA := derive(typeA)
	defer func() { c.DestroyContext(childA) }()
	stableBefore := stableKey(childA)
	diceBefore := diceKey(childA)

	ucm, err := c.UpdateContextMeasurement(parentHandle, update, typeA, 0)
	if err != nil {
		t.Fatalf("[FATAL]: UpdateContextMeasurement failed: %v", err)
	}
	*childA = ucm.NewContextHandle
	*parentHandle = ucm.NewParentContextHandle

	stableAfter := stableKey(childA)
	diceAfter := diceKey(childA)
	if !samePub(stableBefore, stableAfter) {
		t.Errorf("[ERROR]: The stable key must not change when a measurement is updated")
	}
	if samePub(diceBefore, diceAfter) {
		t.Errorf("[ERROR]: The CertifyKey key must change when a measurement is updated")
	}

	// The stable key depends on the SVN, which UpdateContextMeasurement sets.
	ucm, err = c.UpdateContextMeasurement(parentHandle, update, typeA, 1)
	if err != nil {
		t.Fatalf("[FATAL]: UpdateContextMeasurement with a new SVN failed: %v", err)
	}
	*childA = ucm.NewContextHandle
	*parentHandle = ucm.NewParentContextHandle
	if samePub(stableBefore, stableKey(childA)) {
		t.Errorf("[ERROR]: The stable key must change when the SVN is updated")
	}

	childB := derive(typeB)
	defer func() { c.DestroyContext(childB) }()
	if samePub(stableBefore, stableKey(childB)) {
		t.Errorf("[ERROR]: The stable key must depend on the type of the context")
	}
}
