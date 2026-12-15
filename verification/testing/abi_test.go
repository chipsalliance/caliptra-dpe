// Licensed under the Apache-2.0 license

package verification

import (
	"bytes"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/chipsalliance/caliptra-dpe/verification/client"
	"github.com/chipsalliance/caliptra-dpe/verification/sim"
)

type abiSimTarget struct {
	label        string
	minorVersion uint16
	exePath      string
}

func parseABISimTargets(t *testing.T, raw string) []abiSimTarget {
	t.Helper()
	var targets []abiSimTarget
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		parts := strings.SplitN(item, "=", 3)
		if len(parts) != 3 {
			t.Fatalf("invalid DPE_ABI_SIMS entry %q (want label=minor=path)", item)
		}
		minor, err := strconv.ParseUint(parts[1], 10, 16)
		if err != nil {
			t.Fatalf("invalid minor version in %q: %v", item, err)
		}
		targets = append(targets, abiSimTarget{
			label:        parts[0],
			minorVersion: uint16(minor),
			exePath:      parts[2],
		})
	}
	return targets
}

// TestABI exercises the Go client's automatic command-ABI handling across
// pinned historical DPE simulator builds (set via DPE_ABI_SIMS, orchestrated
// by `cargo xtask test abi`).
func TestABI(t *testing.T) {
	raw := os.Getenv("DPE_ABI_SIMS")
	if raw == "" {
		t.Skip("DPE_ABI_SIMS not set; run via 'cargo xtask test abi'")
	}

	targets := parseABISimTargets(t, raw)
	for _, target := range targets {
		t.Run(target.label, func(t *testing.T) {
			runABISuite(t, target)
		})
	}
}

func runABISuite(t *testing.T, target abiSimTarget) {
	// Intentionally leave Csr=false so we can verify legacy (0x4) vs OCP (0x83)
	// StatusArgumentNotSupported normalization on every version.
	support := client.Support{
		Simulation:          true,
		Recursive:           true,
		AutoInit:            true,
		RotateContext:       true,
		X509:                true,
		RetainParentContext: true,
		CdiExport:           target.minorVersion >= 12,
	}

	d := sim.NewSimulator(target.exePath, support)
	d.SetLocality(sim.DPESimulatorAutoInitLocality)
	if err := d.PowerOn(); err != nil {
		t.Fatalf("PowerOn(%s) failed: %v", target.exePath, err)
	}
	defer func() {
		if err := d.PowerOff(); err != nil {
			t.Errorf("PowerOff(%s) failed: %v", target.exePath, err)
		}
	}()

	profile, err := client.GetTransportProfile(&d)
	if err != nil {
		t.Fatalf("GetTransportProfile failed: %v", err)
	}
	c, err := client.NewClient(&d, profile)
	if err != nil {
		t.Fatalf("NewClient(%v) failed: %v", profile, err)
	}

	// GetProfile
	profResp, err := c.GetProfile()
	if err != nil {
		t.Fatalf("GetProfile failed: %v", err)
	}
	if profResp.MajorVersion != 0 || profResp.MinorVersion != target.minorVersion {
		t.Fatalf("GetProfile version = %d.%d, want 0.%d", profResp.MajorVersion, profResp.MinorVersion, target.minorVersion)
	}

	digestLen := profile.GetDigestSize()
	signDataLen := profile.GetSignDataSize()
	label := bytes.Repeat([]byte{0x11}, digestLen)
	input1 := bytes.Repeat([]byte{0x22}, digestLen)
	input2 := bytes.Repeat([]byte{0x33}, digestLen)

	// GetCertificateChain
	chain, err := c.GetCertificateChain()
	if err != nil {
		t.Fatalf("GetCertificateChain failed: %v", err)
	}
	if len(chain) == 0 {
		t.Fatalf("GetCertificateChain returned empty chain")
	}

	// InitializeContext (simulation) + DestroyContext
	simHandle, err := c.InitializeContext(client.InitIsSimulation)
	if err != nil {
		t.Fatalf("InitializeContext(Simulation) failed: %v", err)
	}
	if err := c.DestroyContext(simHandle); err != nil {
		t.Fatalf("DestroyContext(sim) failed: %v", err)
	}

	// Error-code normalization (legacy <= 0.12 vs OCP >= 0.13)
	if err := c.DestroyContext(&InvalidHandle); !errors.Is(err, client.StatusInvalidHandle) {
		t.Errorf("DestroyContext(InvalidHandle) err = %v, want StatusInvalidHandle", err)
	}
	d.SetLocality(sim.DPESimulatorOtherLocality)
	if err := c.DestroyContext(&client.DefaultContextHandle); !errors.Is(err, client.StatusInvalidLocality) {
		t.Errorf("DestroyContext(wrong locality) err = %v, want StatusInvalidLocality", err)
	}
	d.SetLocality(sim.DPESimulatorAutoInitLocality)
	if _, err := c.CertifyKey(&client.DefaultContextHandle, label, client.CertifyKeyCsr, 0); !errors.Is(err, client.StatusArgumentNotSupported) {
		t.Errorf("CertifyKey(CSR unsupported) err = %v, want StatusArgumentNotSupported", err)
	}

	// CertifyKey (X509) & Sign on default context
	certResp, err := c.CertifyKey(&client.DefaultContextHandle, label, client.CertifyKeyX509, 0)
	if err != nil {
		t.Fatalf("CertifyKey(X509) failed: %v", err)
	}
	if len(certResp.Certificate) == 0 || len(certResp.Pub.X) == 0 {
		t.Errorf("CertifyKey(X509) returned empty cert or public key")
	}

	var tbs []byte
	if profile == client.ProfileMldsa87 {
		tbs = client.CalculateExternalMu([]byte("abi-test-msg"), certResp.Pub.X)
	} else {
		tbs = bytes.Repeat([]byte{0x44}, signDataLen)
	}
	signResp, err := c.Sign(&client.DefaultContextHandle, label, 0, tbs)
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}
	if profile == client.ProfileMldsa87 {
		if len(signResp.Signature) == 0 {
			t.Errorf("ML-DSA Sign returned empty signature")
		}
	} else if len(signResp.SignatureR) != signDataLen || len(signResp.SignatureS) != signDataLen {
		t.Errorf("ECDSA Sign returned unexpected signature lengths (%d, %d)", len(signResp.SignatureR), len(signResp.SignatureS))
	}

	// SignRaw & SignRawWithContext version gating on ML-DSA
	if profile == client.ProfileMldsa87 {
		rawResp, err := c.SignRaw(&client.DefaultContextHandle, label, []byte("abi-raw-msg"))
		if err != nil {
			t.Fatalf("SignRaw failed on v0.%d: %v", target.minorVersion, err)
		}
		if len(rawResp.Signature) == 0 {
			t.Errorf("SignRaw returned empty signature")
		}

		ctxResp, err := c.SignRawWithContext(&client.DefaultContextHandle, label, []byte("ctx"), []byte("abi-raw-msg"))
		if target.minorVersion < 14 {
			if !errors.Is(err, client.StatusArgumentNotSupported) {
				t.Errorf("SignRawWithContext on v0.%d err = %v, want StatusArgumentNotSupported", target.minorVersion, err)
			}
		} else {
			if err != nil {
				t.Fatalf("SignRawWithContext on v0.%d failed: %v", target.minorVersion, err)
			}
			if len(ctxResp.Signature) == 0 {
				t.Errorf("SignRawWithContext returned empty signature")
			}
		}
	} else {
		if _, err := c.SignRaw(&client.DefaultContextHandle, label, []byte("msg")); err == nil {
			t.Errorf("SignRaw unexpectedly succeeded on non-ML-DSA profile")
		}
	}

	// RotateContextHandle + DeriveContext (no-SVN <= 0.12 vs SVN >= 0.13,
	// AllowRecursive stripping <= 0.12) + DeriveContext(Recursive) handle
	// normalization (v0.9 ParentContextHandle -> NewContextHandle).
	parentHandle, err := c.RotateContextHandle(&client.DefaultContextHandle, 0)
	if err != nil {
		t.Fatalf("RotateContextHandle failed: %v", err)
	}

	deriveResp, err := c.DeriveContext(parentHandle, input1, client.RetainParentContext|client.AllowRecursive|client.InputAllowX509, 1, 0)
	if err != nil {
		t.Fatalf("DeriveContext(child) failed: %v", err)
	}
	parentHandle = &deriveResp.ParentContextHandle
	childHandle := &deriveResp.NewContextHandle

	recResp, err := c.DeriveContext(childHandle, input2, client.Recursive, 1, 0)
	if err != nil {
		t.Fatalf("DeriveContext(Recursive) failed: %v", err)
	}
	if recResp.NewContextHandle == client.DefaultContextHandle {
		t.Fatalf("DeriveContext(Recursive) returned zero NewContextHandle (parent=%x)", recResp.ParentContextHandle)
	}
	// Prove the normalized NewContextHandle is the real live handle on the server.
	if err := c.DestroyContext(&recResp.NewContextHandle); err != nil {
		t.Fatalf("DestroyContext(recursive child) failed: %v", err)
	}

	// DeriveContext(CdiExport): rejected on < 0.12, succeeds on >= 0.12.
	exportResp, err := c.DeriveContext(parentHandle, input1, client.CdiExport|client.CreateCertificate|client.RetainParentContext, 2, 0)
	if target.minorVersion < 12 {
		if !errors.Is(err, client.StatusArgumentNotSupported) {
			t.Errorf("DeriveContext(CdiExport) on v0.%d err = %v, want StatusArgumentNotSupported", target.minorVersion, err)
		}
	} else {
		if err != nil {
			t.Fatalf("DeriveContext(CdiExport) on v0.%d failed: %v", target.minorVersion, err)
		}
		if exportResp.ExportedCdi == (client.ExportedCdi{}) || len(exportResp.NewCertificate) == 0 {
			t.Errorf("DeriveContext(CdiExport) returned empty CDI or certificate")
		}
		parentHandle = &exportResp.ParentContextHandle
	}

	// UpdateContextMeasurement: rejected on < 0.13, succeeds on >= 0.13.
	child2Resp, err := c.DeriveContext(parentHandle, input1, client.RetainParentContext, 3, 0)
	if err != nil {
		t.Fatalf("DeriveContext(child2) failed: %v", err)
	}
	parentHandle = &child2Resp.ParentContextHandle
	child2Handle := &child2Resp.NewContextHandle

	updResp, err := c.UpdateContextMeasurement(parentHandle, input2, 3)
	if target.minorVersion < 13 {
		if !errors.Is(err, client.StatusInvalidCommand) {
			t.Errorf("UpdateContextMeasurement on v0.%d err = %v, want StatusInvalidCommand", target.minorVersion, err)
		}
		if err := c.DestroyContext(child2Handle); err != nil {
			t.Errorf("DestroyContext(child2) failed: %v", err)
		}
	} else {
		if err != nil {
			t.Fatalf("UpdateContextMeasurement on v0.%d failed: %v", target.minorVersion, err)
		}
		if err := c.DestroyContext(&updResp.NewContextHandle); err != nil {
			t.Errorf("DestroyContext(updated child2) failed: %v", err)
		}
	}
}
