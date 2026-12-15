// Licensed under the Apache-2.0 license

package client

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"testing"
)

// mockTransport records incoming command frames and dispatches them to a handler.
type mockTransport struct {
	profile      Profile
	majorVersion uint16
	minorVersion uint16
	maxTciNodes  uint32
	flags        uint32
	handler      func(hdr CommandHdr, body []byte) (uint32, []byte)
	lastHdr      CommandHdr
	lastBody     []byte
}

func (m *mockTransport) SendCmd(buf []byte) ([]byte, error) {
	if len(buf) < 12 {
		return nil, fmt.Errorf("short command header: %d bytes", len(buf))
	}
	hdr := CommandHdr{
		magic:   binary.LittleEndian.Uint32(buf[0:4]),
		cmd:     CommandCode(binary.LittleEndian.Uint32(buf[4:8])),
		profile: Profile(binary.LittleEndian.Uint32(buf[8:12])),
	}
	if hdr.magic != CmdMagic {
		return nil, fmt.Errorf("bad command magic: 0x%08x", hdr.magic)
	}
	body := buf[12:]

	if hdr.cmd == 0x1 {
		resp := struct {
			Hdr          RespHdr
			MajorVersion uint16
			MinorVersion uint16
			VendorID     uint32
			VendorSku    uint32
			MaxTciNodes  uint32
			Flags        uint32
		}{
			Hdr:          RespHdr{Magic: RespMagic, Status: 0, Profile: m.profile},
			MajorVersion: m.majorVersion,
			MinorVersion: m.minorVersion,
			MaxTciNodes:  m.maxTciNodes,
			Flags:        m.flags,
		}
		out := &bytes.Buffer{}
		_ = binary.Write(out, binary.LittleEndian, resp)
		return out.Bytes(), nil
	}

	m.lastHdr = hdr
	m.lastBody = append([]byte(nil), body...)

	status, respBody := m.handler(hdr, body)
	out := &bytes.Buffer{}
	_ = binary.Write(out, binary.LittleEndian, RespHdr{
		Magic:   RespMagic,
		Status:  Status(status),
		Profile: m.profile,
	})
	out.Write(respBody)
	return out.Bytes(), nil
}

func TestGetProfileVersionValidation(t *testing.T) {
	for _, tc := range []struct {
		major uint16
		minor uint16
		ok    bool
	}{
		{0, 7, false},
		{1, 0, false},
		{0, 8, true},
		{0, 9, true},
		{0, 10, true},
		{0, 11, true},
		{0, 12, true},
		{0, 13, true},
		{0, 14, true},
	} {
		mt := &mockTransport{
			profile:      ProfileMinP256SHA256,
			majorVersion: tc.major,
			minorVersion: tc.minor,
			maxTciNodes:  24,
		}
		c, err := NewDPEABI256Min(mt)
		if tc.ok {
			if err != nil {
				t.Errorf("v%d.%d: unexpected error: %v", tc.major, tc.minor, err)
				continue
			}
			if c.MaxTciNodes != 24 {
				t.Errorf("v%d.%d: MaxTciNodes = %d, want 24", tc.major, tc.minor, c.MaxTciNodes)
			}
		} else if err == nil {
			t.Errorf("v%d.%d: expected error for unsupported version, got nil", tc.major, tc.minor)
		}
	}
}

func TestV08CommandLayoutsAndRouting(t *testing.T) {
	wantHandle := ContextHandle{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	rotatedHandle := ContextHandle{16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1}
	label := bytes.Repeat([]byte{0xAB}, 32)
	inputData := bytes.Repeat([]byte{0xCD}, 32)
	fakeCert := []byte{0x30, 0x82, 0x00, 0x04, 0x01, 0x02, 0x03, 0x04}

	mt := &mockTransport{
		profile:      ProfileMinP256SHA256,
		majorVersion: 0,
		minorVersion: 8,
		maxTciNodes:  24,
		handler: func(hdr CommandHdr, body []byte) (uint32, []byte) {
			out := &bytes.Buffer{}
			switch hdr.cmd {
			case 0xF: // DestroyContext: v0.8 expects 20 bytes (handle + flags)
				if len(body) != 20 {
					t.Errorf("v0.8 DestroyContext body len = %d, want 20", len(body))
					return 3, nil
				}
				flags := binary.LittleEndian.Uint32(body[16:20])
				if flags != destroyDescendantsFlag {
					t.Errorf("v0.8 DestroyContext flags = 0x%08x, want 0x%08x", flags, destroyDescendantsFlag)
				}
				return 0, nil
			case 0x7: // CertifyKey: v0.8 uses Format[4] then Label[32] (Handle[16] + Flags[4] + Format[4] + Label[32])
				if len(body) != 56 {
					t.Errorf("v0.8 CertifyKey body len = %d, want 56", len(body))
					return 3, nil
				}
				gotFormat := binary.LittleEndian.Uint32(body[20:24])
				if gotFormat != uint32(CertifyKeyCsr) {
					t.Errorf("v0.8 CertifyKey format = %d, want %d", gotFormat, CertifyKeyCsr)
				}
				if !bytes.Equal(body[24:56], label) {
					t.Errorf("v0.8 CertifyKey label bytes mismatch at offset 24..56")
				}
				_ = binary.Write(out, binary.LittleEndian, struct {
					NewHandle ContextHandle
					PubX      [32]byte
					PubY      [32]byte
					CertSize  uint32
				}{
					NewHandle: rotatedHandle,
					CertSize:  uint32(len(fakeCert)),
				})
				out.Write(fakeCert)
				return 0, out.Bytes()
			case 0x6: // DeriveContext (DeriveChild): v0.8 expects 60 bytes (no SVN)
				if len(body) != 60 {
					t.Errorf("v0.8 DeriveContext body len = %d, want 60", len(body))
					return 3, nil
				}
				gotFlags := DeriveContextFlags(binary.LittleEndian.Uint32(body[48:52]))
				if gotFlags&AllowRecursive != 0 {
					t.Errorf("v0.8 DeriveContext leaked AllowRecursive flag: 0x%08x", gotFlags)
				}
				_ = binary.Write(out, binary.LittleEndian, struct {
					NewHandle    ContextHandle
					ParentHandle ContextHandle
				}{NewHandle: rotatedHandle, ParentHandle: wantHandle})
				return 0, out.Bytes()
			case 0x81: // ExtendTci: v0.8 expects Handle[16] + InputData[32] = 48 bytes
				if len(body) != 48 {
					t.Errorf("v0.8 ExtendTci body len = %d, want 48", len(body))
					return 3, nil
				}
				if !bytes.Equal(body[16:48], inputData) {
					t.Errorf("v0.8 ExtendTci input data mismatch")
				}
				_ = binary.Write(out, binary.LittleEndian, rotatedHandle)
				return 0, out.Bytes()
			case 0x80: // GetCertificateChain
				_ = binary.Write(out, binary.LittleEndian, uint32(len(fakeCert)))
				out.Write(fakeCert)
				return 0, out.Bytes()
			default:
				t.Errorf("v0.8 unexpected command code 0x%x", hdr.cmd)
				return 2, nil
			}
		},
	}

	c, err := NewDPEABI256Min(mt)
	if err != nil {
		t.Fatalf("NewDPEABI256Min failed: %v", err)
	}

	if err := c.DestroyContext(&wantHandle); err != nil {
		t.Errorf("DestroyContext failed: %v", err)
	}

	certResp, err := c.CertifyKey(&wantHandle, label, CertifyKeyCsr, 0)
	if err != nil {
		t.Fatalf("CertifyKey failed: %v", err)
	}
	if !bytes.Equal(certResp.Certificate, fakeCert) {
		t.Errorf("CertifyKey cert mismatch")
	}

	// DeriveContext strips AllowRecursive and omits Svn.
	if _, err := c.DeriveContext(&wantHandle, inputData, RetainParentContext|AllowRecursive, 1, 0); err != nil {
		t.Errorf("DeriveContext failed: %v", err)
	}

	// Recursive translates to ExtendTci (0x81) on v0.8.
	extResp, err := c.DeriveContext(&wantHandle, inputData, Recursive, 0, 0)
	if err != nil {
		t.Fatalf("DeriveContext(Recursive) on v0.8 failed: %v", err)
	}
	if extResp.NewContextHandle != rotatedHandle {
		t.Errorf("ExtendTci returned handle %x, want %x", extResp.NewContextHandle, rotatedHandle)
	}

	// Recursive combined with other flags is rejected on v0.8.
	if _, err := c.DeriveContext(&wantHandle, inputData, Recursive|RetainParentContext, 0, 0); !errors.Is(err, StatusArgumentNotSupported) {
		t.Errorf("DeriveContext(Recursive|RetainParentContext) err = %v, want StatusArgumentNotSupported", err)
	}

	// CDI export and bit 26 (AllowNewContextToExport) are rejected on v0.8.
	for _, flag := range []DeriveContextFlags{CdiExport, CreateCertificate, AllowNewContextToExport} {
		if _, err := c.DeriveContext(&wantHandle, inputData, flag, 0, 0); !errors.Is(err, StatusArgumentNotSupported) {
			t.Errorf("DeriveContext(0x%08x) err = %v, want StatusArgumentNotSupported", flag, err)
		}
	}

	// GetCertificateChain uses 0x80 and handles trimmed (non-2048-padded) chunks.
	chain, err := c.GetCertificateChain()
	if err != nil {
		t.Fatalf("GetCertificateChain failed: %v", err)
	}
	if !bytes.Equal(chain, fakeCert) {
		t.Errorf("GetCertificateChain mismatch")
	}

	// v0.13+ commands/features fail fast on v0.8.
	if _, err := c.UpdateContextMeasurement(&wantHandle, inputData, 1); !errors.Is(err, StatusInvalidCommand) {
		t.Errorf("UpdateContextMeasurement err = %v, want StatusInvalidCommand", err)
	}
	if _, err := c.SignRaw(&wantHandle, label, []byte("msg")); !errors.Is(err, StatusArgumentNotSupported) {
		t.Errorf("SignRaw err = %v, want StatusArgumentNotSupported", err)
	}
	if _, err := c.SignRawWithContext(&wantHandle, label, []byte("ctx"), []byte("msg")); !errors.Is(err, StatusArgumentNotSupported) {
		t.Errorf("SignRawWithContext err = %v, want StatusArgumentNotSupported", err)
	}
}

func TestV09ThroughV014CommandLayouts(t *testing.T) {
	handle := ContextHandle{1, 2, 3}
	rotated := ContextHandle{9, 8, 7}
	label32 := bytes.Repeat([]byte{0x11}, 32)
	input32 := bytes.Repeat([]byte{0x22}, 32)
	fakeCert := []byte{0x30, 0x03, 0x01, 0x02, 0x03}

	for _, minor := range []uint16{9, 10, 11, 12, 13, 14} {
		t.Run(fmt.Sprintf("v0.%d", minor), func(t *testing.T) {
			profile := ProfileMinP256SHA256
			if minor >= 11 {
				profile = ProfileP256SHA256
			}
			mt := &mockTransport{
				profile:      profile,
				majorVersion: 0,
				minorVersion: minor,
				maxTciNodes:  32,
				handler: func(hdr CommandHdr, body []byte) (uint32, []byte) {
					out := &bytes.Buffer{}
					switch hdr.cmd {
					case 0xF: // DestroyContext: 16B on >= v0.9
						if len(body) != 16 {
							t.Errorf("v0.%d DestroyContext len = %d, want 16", minor, len(body))
							return 3, nil
						}
						return 0, nil
					case 0x9: // CertifyKey: Format[4] then Label[32]
						if len(body) != 56 {
							t.Errorf("v0.%d CertifyKey len = %d, want 56", minor, len(body))
							return 3, nil
						}
						if got := binary.LittleEndian.Uint32(body[20:24]); got != uint32(CertifyKeyX509) {
							t.Errorf("v0.%d CertifyKey format = %d, want %d", minor, got, CertifyKeyX509)
						}
						if !bytes.Equal(body[24:56], label32) {
							t.Errorf("v0.%d CertifyKey label mismatch at offset 24..56", minor)
						}
						_ = binary.Write(out, binary.LittleEndian, struct {
							NewHandle ContextHandle
							PubX      [32]byte
							PubY      [32]byte
							CertSize  uint32
						}{NewHandle: rotated, CertSize: uint32(len(fakeCert))})
						out.Write(fakeCert)
						return 0, out.Bytes()
					case 0x8: // DeriveContext
						wantLen := 60
						if minor >= 13 {
							wantLen = 64
						}
						if len(body) != wantLen {
							t.Errorf("v0.%d DeriveContext len = %d, want %d", minor, len(body), wantLen)
							return 3, nil
						}
						flags := DeriveContextFlags(binary.LittleEndian.Uint32(body[48:52]))
						if minor < 13 && flags&AllowRecursive != 0 {
							t.Errorf("v0.%d DeriveContext leaked AllowRecursive", minor)
						}
						if minor >= 13 && flags&AllowRecursive == 0 && flags&Recursive == 0 && flags&CdiExport == 0 {
							t.Errorf("v0.%d DeriveContext stripped AllowRecursive unexpectedly", minor)
						}
						if flags&CdiExport != 0 {
							_ = binary.Write(out, binary.LittleEndian, struct {
								NewHandle    ContextHandle
								ParentHandle ContextHandle
								ExportedCdi  ExportedCdi
								CertSize     uint32
							}{
								NewHandle:   ContextHandle{0xFF},
								ExportedCdi: ExportedCdi{0xAA},
								CertSize:    uint32(len(fakeCert)),
							})
							out.Write(fakeCert)
							return 0, out.Bytes()
						}
						if flags&Recursive != 0 && minor == 9 {
							// v0.9 returned rotated handle in ParentContextHandle.
							_ = binary.Write(out, binary.LittleEndian, struct {
								NewHandle    ContextHandle
								ParentHandle ContextHandle
							}{NewHandle: DefaultContextHandle, ParentHandle: rotated})
							return 0, out.Bytes()
						}
						_ = binary.Write(out, binary.LittleEndian, struct {
							NewHandle    ContextHandle
							ParentHandle ContextHandle
						}{NewHandle: rotated, ParentHandle: DefaultContextHandle})
						return 0, out.Bytes()
					case 0x80000000: // UpdateContextMeasurement
						_ = binary.Write(out, binary.LittleEndian, UpdateContextMeasurementResp{
							NewContextHandle:       rotated,
							NewParentContextHandle: handle,
						})
						return 0, out.Bytes()
					default:
						t.Errorf("v0.%d unexpected cmd 0x%x", minor, hdr.cmd)
						return 2, nil
					}
				},
			}

			c, err := NewClient(mt, profile)
			if err != nil {
				t.Fatalf("NewClient failed: %v", err)
			}

			if err := c.DestroyContext(&handle); err != nil {
				t.Errorf("DestroyContext failed: %v", err)
			}
			if _, err := c.CertifyKey(&handle, label32, CertifyKeyX509, 0); err != nil {
				t.Errorf("CertifyKey failed: %v", err)
			}
			if _, err := c.DeriveContext(&handle, input32, AllowRecursive, 1, 0); err != nil {
				t.Errorf("DeriveContext failed: %v", err)
			}

			// Recursive handle normalization on v0.9 and passthrough on >= v0.10.
			recResp, err := c.DeriveContext(&handle, input32, Recursive, 1, 0)
			if err != nil {
				t.Fatalf("DeriveContext(Recursive) failed: %v", err)
			}
			if recResp.NewContextHandle != rotated || recResp.ParentContextHandle != DefaultContextHandle {
				t.Errorf("v0.%d Recursive handles = (%x, %x), want (%x, 0)", minor, recResp.NewContextHandle, recResp.ParentContextHandle, rotated)
			}

			// CDI export supported on >= 0.12 only.
			_, err = c.DeriveContext(&handle, input32, CdiExport|CreateCertificate, 1, 0)
			if minor < 12 && !errors.Is(err, StatusArgumentNotSupported) {
				t.Errorf("v0.%d CdiExport err = %v, want StatusArgumentNotSupported", minor, err)
			} else if minor >= 12 && err != nil {
				t.Errorf("v0.%d CdiExport unexpected error: %v", minor, err)
			}

			// UpdateContextMeasurement supported on >= 0.13 only.
			_, err = c.UpdateContextMeasurement(&handle, input32, 1)
			if minor < 13 && !errors.Is(err, StatusInvalidCommand) {
				t.Errorf("v0.%d UpdateContextMeasurement err = %v, want StatusInvalidCommand", minor, err)
			} else if minor >= 13 && err != nil {
				t.Errorf("v0.%d UpdateContextMeasurement unexpected error: %v", minor, err)
			}
		})
	}
}

func TestSignRawAndContextVersionGating(t *testing.T) {
	handle := ContextHandle{1}
	label := bytes.Repeat([]byte{0x33}, 48)
	var fakeSig Mldsa87Signature
	fakeSig[0] = 0x42
	fakeSig[len(fakeSig)-1] = 0x99

	for _, minor := range []uint16{13, 14} {
		for _, withTrailingPad := range []bool{false, true} {
			mt := &mockTransport{
				profile:      ProfileMldsa87,
				majorVersion: 0,
				minorVersion: minor,
				handler: func(hdr CommandHdr, body []byte) (uint32, []byte) {
					out := &bytes.Buffer{}
					_ = binary.Write(out, binary.LittleEndian, handle)
					out.Write(fakeSig[:])
					if withTrailingPad {
						out.WriteByte(0)
					}
					return 0, out.Bytes()
				},
			}
			c, err := NewDPEABIMldsa87(mt)
			if err != nil {
				t.Fatalf("NewDPEABIMldsa87(v0.%d): %v", minor, err)
			}

			resp, err := c.SignRaw(&handle, label, []byte("hello"))
			if err != nil {
				t.Fatalf("v0.%d (pad=%v) SignRaw failed: %v", minor, withTrailingPad, err)
			}
			if !bytes.Equal(resp.Signature, fakeSig[:]) {
				t.Errorf("v0.%d (pad=%v) SignRaw signature mismatch", minor, withTrailingPad)
			}

			_, err = c.SignRawWithContext(&handle, label, []byte("ctx"), []byte("hello"))
			if minor < 14 {
				if !errors.Is(err, StatusArgumentNotSupported) {
					t.Errorf("v0.%d SignRawWithContext err = %v, want StatusArgumentNotSupported", minor, err)
				}
			} else {
				if err != nil {
					t.Errorf("v0.%d SignRawWithContext unexpected error: %v", minor, err)
				}
				oversized := make([]byte, SignRawMaxSize-len("ctx"))
				if _, err := c.SignRawWithContext(&handle, label, []byte("ctx"), oversized); err == nil {
					t.Errorf("v0.%d SignRawWithContext expected error for oversized message", minor)
				}
			}
		}
	}
}

func TestStatusNormalizationAndCompoundErrors(t *testing.T) {
	handle := ContextHandle{1}

	legacyCases := []struct {
		raw  uint32
		want Status
	}{
		{0x1, StatusInternalError},
		{0x2, StatusInvalidCommand},
		{0x3, StatusInvalidArgument},
		{0x4, StatusArgumentNotSupported},
		{0x1000, StatusInvalidHandle},
		{0x1001, StatusInvalidLocality},
		{0x1003, StatusMaxTCIs},
		{0x1004, StatusPlatformError},
		{0x1005, StatusCryptoError},
		{0x1006, StatusCryptoError},
		{0x1007, StatusCryptoError},
		{0x01000005, StatusPlatformError},
		{0x02000007, StatusCryptoError},
	}

	for _, tc := range legacyCases {
		mt := &mockTransport{
			profile:      ProfileP256SHA256,
			majorVersion: 0,
			minorVersion: 12,
			handler: func(hdr CommandHdr, body []byte) (uint32, []byte) {
				return tc.raw, nil
			},
		}
		c, err := NewDPEABI256(mt)
		if err != nil {
			t.Fatalf("NewDPEABI256: %v", err)
		}
		err = c.DestroyContext(&handle)
		if !errors.Is(err, tc.want) {
			t.Errorf("v0.12 raw status 0x%x: got %v, want errors.Is(_, %v)", tc.raw, err, tc.want)
		}
	}

	ocpCases := []struct {
		raw  uint32
		want Status
	}{
		{0x4, StatusSessionExhausted},
		{0x80, StatusInvalidHandle},
		{0x81, StatusInvalidLocality},
		{0x82, StatusHandleDefined},
		{0x83, StatusArgumentNotSupported},
		{0x84, StatusAlreadyInitialized},
		{0x85, StatusInvalidParentLocality},
		{0x91, StatusMaxTCIs},
		{0x01000001, StatusPlatformError},
		{0x02000002, StatusCryptoError},
		{0x03000003, StatusValidationError},
	}

	for _, tc := range ocpCases {
		mt := &mockTransport{
			profile:      ProfileP256SHA256,
			majorVersion: 0,
			minorVersion: 13,
			handler: func(hdr CommandHdr, body []byte) (uint32, []byte) {
				return tc.raw, nil
			},
		}
		c, err := NewDPEABI256(mt)
		if err != nil {
			t.Fatalf("NewDPEABI256: %v", err)
		}
		err = c.DestroyContext(&handle)
		if !errors.Is(err, tc.want) {
			t.Errorf("v0.13 raw status 0x%x: got %v, want errors.Is(_, %v)", tc.raw, err, tc.want)
		}
	}

	// Compound errors must not match unrelated bases.
	if errors.Is(Status(0x01000001), StatusCryptoError) {
		t.Errorf("Platform compound error matched StatusCryptoError")
	}
}

func TestGetCertificateChainMultiChunkAndPadded(t *testing.T) {
	fullChain := bytes.Repeat([]byte{0x5A}, MaxChunkSize+123)

	for _, padded := range []bool{false, true} {
		mt := &mockTransport{
			profile:      ProfileP256SHA256,
			majorVersion: 0,
			minorVersion: 12,
			handler: func(hdr CommandHdr, body []byte) (uint32, []byte) {
				offset := binary.LittleEndian.Uint32(body[0:4])
				size := binary.LittleEndian.Uint32(body[4:8])
				if int(offset) >= len(fullChain) {
					return 3, nil // StatusInvalidArgument
				}
				end := int(offset + size)
				if end > len(fullChain) {
					end = len(fullChain)
				}
				chunk := fullChain[offset:end]
				out := &bytes.Buffer{}
				_ = binary.Write(out, binary.LittleEndian, uint32(len(chunk)))
				out.Write(chunk)
				if padded && len(chunk) < MaxChunkSize {
					out.Write(make([]byte, MaxChunkSize-len(chunk)))
				}
				return 0, out.Bytes()
			},
		}
		c, err := NewDPEABI256(mt)
		if err != nil {
			t.Fatalf("NewDPEABI256: %v", err)
		}
		got, err := c.GetCertificateChain()
		if err != nil {
			t.Fatalf("GetCertificateChain (padded=%v) failed: %v", padded, err)
		}
		if !bytes.Equal(got, fullChain) {
			t.Errorf("GetCertificateChain (padded=%v): got %d bytes, want %d", padded, len(got), len(fullChain))
		}
	}
}
