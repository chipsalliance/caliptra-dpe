// Licensed under the Apache-2.0 license

package client

import (
	"encoding/binary"
	"errors"
	"fmt"
	"reflect"

	"golang.org/x/crypto/sha3"
)

// DefaultContextHandle is the default DPE context handle
var DefaultContextHandle = ContextHandle{0}

// Profile-defined constants
const (
	CmdMagic  uint32 = 0x44504543
	RespMagic uint32 = 0x44504552

	CurrentProfileMajorVersion uint16 = 0
	CurrentProfileMinorVersion uint16 = 14

	// Max size for raw sign data (matches DPE fixed-size command layout).
	SignRawMaxSize = 1024
)

// CommandCode is a DPE command code
type CommandCode uint32

// Support is the set of features a DPE supports
type Support struct {
	Simulation          bool
	Recursive           bool
	AutoInit            bool
	RotateContext       bool
	X509                bool
	Csr                 bool
	IsSymmetric         bool
	InternalInfo        bool
	InternalDice        bool
	RetainParentContext bool
	CdiExport           bool
	// Not a compile time feature but a runtime feature to determine if all DICE extensions
	// should be marked as critical.
	// It's passed to the caliptra simulator using this flag, but there is no real "Support" feature this maps to.
	DpeInstanceMarkDiceExtensionsCritical bool
}

// profileCommandCodes holds command codes for a specific revision of the
// DPE iRoT profile.
type profileCommandCodes struct {
	GetProfile               CommandCode
	InitializeContext        CommandCode
	DeriveContext            CommandCode
	CertifyKey               CommandCode
	Sign                     CommandCode
	RotateContextHandle      CommandCode
	DestroyContext           CommandCode
	GetCertificateChain      CommandCode
	ExtendTci                CommandCode
	UpdateContextMeasurement CommandCode
}

// profileInfo holds constants and ABI layout flags defined in a specific
// version of the DPE iRoT profile (one canonical ABI per minor version).
type profileInfo struct {
	MajorVersion             uint16
	MinorVersion             uint16
	Codes                    profileCommandCodes
	DestroyHasFlags          bool
	DeriveHasSvn             bool
	RecursiveReturnsInParent bool
	SupportsCdiExport        bool
	SupportsAllowRecursive   bool
	SupportsUpdateMeas       bool
	SupportsSignRaw          bool
	SupportsSignRawCtx       bool
	LegacyErrorCodes         bool
}

const destroyDescendantsFlag uint32 = 1 << 31

// getProfileInfo returns the canonical ABI specification for the given DPE
// profile major and minor version (v0.8 and newer).
func getProfileInfo(major, minor uint16) (profileInfo, error) {
	if major != 0 || minor < 8 {
		return profileInfo{}, fmt.Errorf("unknown DPE profile version %d.%d", major, minor)
	}

	if minor == 8 {
		return profileInfo{
			MajorVersion: major,
			MinorVersion: minor,
			Codes: profileCommandCodes{
				GetProfile:          0x1,
				InitializeContext:   0x5,
				DeriveContext:       0x6,
				CertifyKey:          0x7,
				Sign:                0x8,
				RotateContextHandle: 0xE,
				DestroyContext:      0xF,
				GetCertificateChain: 0x80,
				ExtendTci:           0x81,
			},
			DestroyHasFlags:  true,
			LegacyErrorCodes: true,
		}, nil
	}

	info := profileInfo{
		MajorVersion: major,
		MinorVersion: minor,
		Codes: profileCommandCodes{
			GetProfile:          0x1,
			InitializeContext:   0x7,
			DeriveContext:       0x8,
			CertifyKey:          0x9,
			Sign:                0xa,
			RotateContextHandle: 0xe,
			DestroyContext:      0xf,
			GetCertificateChain: 0x10,
		},
		RecursiveReturnsInParent: minor == 9,
		SupportsCdiExport:        minor >= 12,
		DeriveHasSvn:             minor >= 13,
		SupportsAllowRecursive:   minor >= 13,
		SupportsUpdateMeas:       minor >= 13,
		SupportsSignRaw:          minor >= 13,
		SupportsSignRawCtx:       minor >= 14,
		LegacyErrorCodes:         minor <= 12,
	}
	if info.SupportsUpdateMeas {
		info.Codes.UpdateContextMeasurement = 0x80000000
	}
	return info, nil
}

// CommandHdr is the DPE command header common to all commands
type CommandHdr struct {
	magic   uint32
	cmd     CommandCode
	profile Profile
}

// RespHdr is the DPE response header common to all responses
type RespHdr struct {
	Magic   uint32
	Status  Status
	Profile Profile
}

// InitCtxCmd is the input parameters to InitializeContext
type InitCtxCmd struct {
	flags InitCtxFlags
}

// InitCtxFlags is the input flags to InitializeContext
type InitCtxFlags uint32

// Supported flags to InitializeContext
const (
	InitIsSimulation InitCtxFlags = 1 << 31
	InitIsDefault    InitCtxFlags = 1 << 30
)

// ContextHandle is a DPE context handle
type ContextHandle [16]byte

// ExportedCdi is a handle to an exported CDI
type ExportedCdi [32]byte

// DestroyCtxCmd is input parameters to DestroyContext
type DestroyCtxCmd struct {
	handle ContextHandle
}

// InitCtxResp is the response parameters from InitializeContext
type InitCtxResp struct {
	Handle ContextHandle
}

// GetProfileResp is the response from GetProfile
type GetProfileResp struct {
	Profile      Profile
	MajorVersion uint16
	MinorVersion uint16
	VendorID     uint32
	VendorSku    uint32
	MaxTciNodes  uint32
	Flags        uint32
}

// CertifyKeyFlags is the input flags to CertifyKey
type CertifyKeyFlags uint32

// CertifyKeyFormat is the requested output format of the DPE key certification
type CertifyKeyFormat uint32

// Supported CertifyKey formats
const (
	CertifyKeyX509 CertifyKeyFormat = 0
	CertifyKeyCsr  CertifyKeyFormat = 1
)

// CertifyKeyReq is the input request to CertifyKey
type CertifyKeyReq[Digest DigestAlgorithm] struct {
	ContextHandle ContextHandle
	Flags         CertifyKeyFlags
	Format        CertifyKeyFormat
	Label         Digest
}

// CertifyKeyResp is the output response from CertifyKey
type CertifyKeyResp[CurveParameter Curve, Digest DigestAlgorithm] struct {
	NewContextHandle  ContextHandle
	DerivedPublicKeyX CurveParameter
	DerivedPublicKeyY CurveParameter
	Certificate       []byte
}

// GetCertificateChainReq is the input request to GetCertificateChain
type GetCertificateChainReq struct {
	Offset uint32
	Size   uint32
}

// GetCertificateChainResp is the output response from GetCertificateChain
type GetCertificateChainResp struct {
	CertificateSize  uint32
	CertificateChain []byte
}

// RotateContextHandleFlags is the input flags to RotateContextHandle
type RotateContextHandleFlags uint32

// Supported RotateContextHandle flags
const (
	TargetIsDefault RotateContextHandleFlags = 1 << 31
)

// RotateContextHandleCmd is the input command to RotateContextHandle
type RotateContextHandleCmd struct {
	Handle ContextHandle
	Flags  RotateContextHandleFlags
}

// RotatedContextHandle is the response from RotateContextHandle
type RotatedContextHandle struct {
	NewContextHandle ContextHandle
}

// DeriveContextFlags is the input flags to DeriveContext
type DeriveContextFlags uint32

// Supported flags to DeriveContext
const (
	InternalInputInfo       DeriveContextFlags = 1 << 31
	InternalInputDice       DeriveContextFlags = 1 << 30
	RetainParentContext     DeriveContextFlags = 1 << 29
	MakeDefault             DeriveContextFlags = 1 << 28
	ChangeLocality          DeriveContextFlags = 1 << 27
	AllowNewContextToExport DeriveContextFlags = 1 << 26
	InputAllowX509          DeriveContextFlags = 1 << 25
	Recursive               DeriveContextFlags = 1 << 24
	CdiExport               DeriveContextFlags = 1 << 23
	CreateCertificate       DeriveContextFlags = 1 << 22
	// AllowRecursive permits future DeriveContext(Recursive) calls on the created child context.
	// Without this flag the child context will reject recursive TCI updates.
	AllowRecursive DeriveContextFlags = 1 << 21
)

// DeriveContextReq is the input request to DeriveContext
type DeriveContextReq[Digest DigestAlgorithm] struct {
	ContextHandle  ContextHandle
	InputData      Digest
	Flags          DeriveContextFlags
	TciType        uint32
	TargetLocality uint32
	Svn            uint32
}

// DeriveContextResp is the output response from DeriveContext
type DeriveContextResp struct {
	NewContextHandle    ContextHandle
	ParentContextHandle ContextHandle
	ExportedCdi         ExportedCdi
	CertificateSize     uint32
	NewCertificate      []byte
}

// UpdateContextMeasurementCmd is the vendor command 0x80000000: update a child TCI
// authorized by the parent handle rather than the child handle.
type UpdateContextMeasurementCmd[Digest DigestAlgorithm] struct {
	ParentContextHandle ContextHandle
	InputData           Digest
	Reserved            uint32
	TciType             uint32
	// ReservedSvn is reserved for future use and ignored by this command.
	// SVN is fixed at context creation and cannot be changed by UpdateContextMeasurement.
	ReservedSvn uint32
}

// UpdateContextMeasurementResp is the output response from UpdateContextMeasurement.
type UpdateContextMeasurementResp struct {
	// NewContextHandle is the rotated handle for the updated child context.
	NewContextHandle ContextHandle
	// NewParentContextHandle is the rotated handle for the parent context.
	NewParentContextHandle ContextHandle
}

// SignFlags is the input flags to Sign
type SignFlags uint32

const (
	SignFlagIsRaw      SignFlags = 1 << 0
	SignFlagHasContext SignFlags = 1 << 1
)

// SignReq is the input request to Sign
type SignReq[Digest DigestAlgorithm, SignData DigestAlgorithm] struct {
	ContextHandle ContextHandle
	Label         Digest
	Flags         SignFlags
	ToBeSigned    SignData
}

// SignRawCmd is the input request to Sign in raw mode.
type SignRawCmd[Digest DigestAlgorithm] struct {
	ContextHandle ContextHandle
	Label         Digest
	Flags         SignFlags
	Size          uint32
	RawData       [SignRawMaxSize]byte
}

// ECDSASignature represents an ECDSA signature with R and S values
type ECDSASignature[Digest DigestAlgorithm] struct {
	R Digest
	S Digest
}

// SignResp is the output response from Sign
type SignResp[Signature any] struct {
	NewContextHandle ContextHandle
	Signature        Signature
}

// DPEABI is a connection to a DPE instance, parameterized by hash algorithm and ECC curve.
type DPEABI[CurveParameter Curve, Digest DigestAlgorithm, Cert DPECertificate, SignData DigestAlgorithm, Signature any] struct {
	transport    Transport
	constants    profileInfo
	Profile      Profile
	MajorVersion uint16
	MinorVersion uint16
	VendorID     uint32
	VendorSku    uint32
	MaxTciNodes  uint32
	Flags        uint32
}

// DPEABI256Min is a client that implements DPE_PROFILE_IROT_P256_SHA256
type DPEABI256Min = DPEABI[NISTP256Parameter, SHA256Digest, DPEMinCertificate, SHA256Digest, ECDSASignature[SHA256Digest]]

// DPEABI384Min is a client that implements DPE_PROFILE_IROT_P384_SHA384
type DPEABI384Min = DPEABI[NISTP384Parameter, SHA384Digest, DPEMinCertificate, SHA384Digest, ECDSASignature[SHA384Digest]]

// DPEABI256 is a client that implements DPE_PROFILE_IROT_P256_SHA256
type DPEABI256 = DPEABI[NISTP256Parameter, SHA256Digest, DPEFullCertificate, SHA256Digest, ECDSASignature[SHA256Digest]]

// DPEABI384 is a client that implements DPE_PROFILE_IROT_P384_SHA384
type DPEABI384 = DPEABI[NISTP384Parameter, SHA384Digest, DPEFullCertificate, SHA384Digest, ECDSASignature[SHA384Digest]]

// DPEABIMldsa87 is a client that implements DPE_PROFILE_IROT_MLDSA_87
type DPEABIMldsa87 = DPEABI[Mldsa87Parameter, SHA384Digest, DPEMldsaCertificate, MldsaDigest, Mldsa87Signature]

// dpeProfileImplementsTypeConstraints checks that the requested DPEABI type constraints are compatible with the DPE profile.
func dpeProfileImplementsTypeConstraints[C Curve, D DigestAlgorithm, Cert DPECertificate, SD DigestAlgorithm, S any](profile Profile) error {
	// Test that the expected value types produced by each DPE profile can be assigned to variables of type C and D
	var c C
	var d D
	var cert Cert
	var sd SD
	var s S

	var targetProfile Profile
	_, isP256 := any(c).(NISTP256Parameter)
	_, isSHA256 := any(d).(SHA256Digest)
	_, isP384 := any(c).(NISTP384Parameter)
	_, isSHA384 := any(d).(SHA384Digest)
	_, isMldsa87Param := any(c).(Mldsa87Parameter)
	_, isMin := any(cert).(DPEMinCertificate)
	_, isMldsaCert := any(cert).(DPEMldsaCertificate)
	_, isSHA256SignData := any(sd).(SHA256Digest)
	_, isSHA384SignData := any(sd).(SHA384Digest)
	_, isMldsaSignData := any(sd).(MldsaDigest)
	_, isEcdsa256Sig := any(s).(ECDSASignature[SHA256Digest])
	_, isEcdsa384Sig := any(s).(ECDSASignature[SHA384Digest])
	_, isMldsa87Sig := any(s).(Mldsa87Signature)

	if isP256 && isSHA256 && isMin && isEcdsa256Sig && isSHA256SignData {
		targetProfile = ProfileMinP256SHA256
	} else if isP384 && isSHA384 && isMin && isEcdsa384Sig && isSHA384SignData {
		targetProfile = ProfileMinP384SHA384
	} else if isP256 && isSHA256 && !isMin && isEcdsa256Sig && isSHA256SignData {
		targetProfile = ProfileP256SHA256
	} else if isP384 && isSHA384 && !isMin && isEcdsa384Sig && isSHA384SignData {
		targetProfile = ProfileP384SHA384
	} else if isMldsa87Param && isSHA384 && isMldsaCert && isMldsa87Sig && isMldsaSignData {
		targetProfile = ProfileMldsa87
	} else {
		return fmt.Errorf("client requested (Curve = %v, Digest = %v, Certificate = %v, SignData = %v, Signature = %v), this is an invalid DPE profile",
			reflect.TypeOf(c), reflect.TypeOf(d), reflect.TypeOf(cert), reflect.TypeOf(sd), reflect.TypeOf(s))
	}

	if profile != targetProfile {
		return fmt.Errorf("expected profile %v, got profile %v", targetProfile, profile)
	}

	return nil
}

// newDPEABI initializes a new DPE client.
func newDPEABI[C Curve, D DigestAlgorithm, Cert DPECertificate, SD DigestAlgorithm, S any](t Transport) (*DPEABI[C, D, Cert, SD, S], error) {
	rsp, err := getProfile(t)
	if err != nil {
		return nil, fmt.Errorf("could not query DPE for profile: %w", err)
	}

	if err := dpeProfileImplementsTypeConstraints[C, D, Cert, SD, S](rsp.Profile); err != nil {
		return nil, err
	}

	constants, err := getProfileInfo(rsp.MajorVersion, rsp.MinorVersion)
	if err != nil {
		return nil, err
	}

	return &DPEABI[C, D, Cert, SD, S]{
		transport:    t,
		constants:    constants,
		Profile:      rsp.Profile,
		MajorVersion: rsp.MajorVersion,
		MinorVersion: rsp.MinorVersion,
		VendorID:     rsp.VendorID,
		VendorSku:    rsp.VendorSku,
		MaxTciNodes:  rsp.MaxTciNodes,
		Flags:        rsp.Flags,
	}, nil
}

// NewDPEABI256 is a convenience wrapper for NewDPEABI[NISTP256Parameter, SHA256Digest, DPEFullCertificate, ECDSASignature[SHA256Digest]].
func NewDPEABI256(t Transport) (*DPEABI256, error) {
	return newDPEABI[NISTP256Parameter, SHA256Digest, DPEFullCertificate, SHA256Digest, ECDSASignature[SHA256Digest]](t)
}

// NewDPEABI384 is a convenience wrapper for NewDPEABI[NISTP384Parameter, SHA384Digest, DPEFullCertificate, ECDSASignature[SHA384Digest]].
func NewDPEABI384(t Transport) (*DPEABI384, error) {
	return newDPEABI[NISTP384Parameter, SHA384Digest, DPEFullCertificate, SHA384Digest, ECDSASignature[SHA384Digest]](t)
}

// NewDPEABI256Min is a convenience wrapper for NewDPEABI[NISTP256Parameter, SHA256Digest, DPEMinCertificate, ECDSASignature[SHA256Digest]].
func NewDPEABI256Min(t Transport) (*DPEABI256Min, error) {
	return newDPEABI[NISTP256Parameter, SHA256Digest, DPEMinCertificate, SHA256Digest, ECDSASignature[SHA256Digest]](t)
}

// NewDPEABI384Min is a convenience wrapper for NewDPEABI[NISTP384Parameter, SHA384Digest, DPEMinCertificate, ECDSASignature[SHA384Digest]].
func NewDPEABI384Min(t Transport) (*DPEABI384Min, error) {
	return newDPEABI[NISTP384Parameter, SHA384Digest, DPEMinCertificate, SHA384Digest, ECDSASignature[SHA384Digest]](t)
}

// NewDPEABIMldsa87 is a convenience wrapper for NewDPEABI[Mldsa87Parameter, SHA384Digest, DPEMldsaCertificate, Mldsa87Signature].
func NewDPEABIMldsa87(t Transport) (*DPEABIMldsa87, error) {
	return newDPEABI[Mldsa87Parameter, SHA384Digest, DPEMldsaCertificate, MldsaDigest, Mldsa87Signature](t)
}

// InitializeContextABI calls InitializeContext
func (c *DPEABI[_, _, _, _, _]) InitializeContextABI(cmd *InitCtxCmd) (*InitCtxResp, error) {
	var respStruct InitCtxResp

	if _, _, err := execCommand(c.transport, c.constants.Codes.InitializeContext, c.Profile, c.constants.LegacyErrorCodes, cmd, &respStruct); err != nil {
		return nil, err
	}

	return &respStruct, nil
}

// GetTransportProfile gets the profile for transport `t`
func GetTransportProfile(t Transport) (Profile, error) {
	resp, err := getProfile(t)
	if err != nil {
		return 0, err
	}

	return resp.Profile, nil
}

// getProfile is an internal helper for handling GetProfile as part of either the client API or initialization.
func getProfile(t Transport) (*GetProfileResp, error) {
	// GetProfile does not take any parameters.
	cmd := struct{}{}

	// Define an anonymous struct for the actual wire-format members of GetProfile,
	// since GetProfileResp includes the actual profile copied from the response header.
	respStruct := struct {
		MajorVersion uint16
		MinorVersion uint16
		VendorID     uint32
		VendorSku    uint32
		MaxTciNodes  uint32
		Flags        uint32
	}{}

	// GetProfile command code is 1 in all revisions of the spec
	getProfile := CommandCode(0x1)
	respHdr, _, err := execCommand(t, getProfile, 0, false, cmd, &respStruct)
	if err != nil {
		return nil, err
	}

	return &GetProfileResp{
		// Special case for GetProfile: copy the profile from the inner packet header into the response structure.
		Profile:      respHdr.Profile,
		MajorVersion: respStruct.MajorVersion,
		MinorVersion: respStruct.MinorVersion,
		VendorID:     respStruct.VendorID,
		VendorSku:    respStruct.VendorSku,
		MaxTciNodes:  respStruct.MaxTciNodes,
		Flags:        respStruct.Flags,
	}, nil
}

// GetProfileABI calls the DPE GetProfile for this ABI
func (c *DPEABI[_, _, _, _, _]) GetProfileABI() (*GetProfileResp, error) {
	return getProfile(c.transport)
}

// DestroyContextABI calls the DPE DestroyContext for this ABI
func (c *DPEABI[_, _, _, _, _]) DestroyContextABI(cmd *DestroyCtxCmd) error {
	// DestroyContext does not return any parameters.
	respStruct := struct{}{}

	var wireCmd any = cmd
	if c.constants.DestroyHasFlags {
		wireCmd = struct {
			Handle ContextHandle
			Flags  uint32
		}{
			Handle: cmd.handle,
			Flags:  destroyDescendantsFlag,
		}
	}

	if _, _, err := execCommand(c.transport, c.constants.Codes.DestroyContext, c.Profile, c.constants.LegacyErrorCodes, wireCmd, &respStruct); err != nil {
		return err
	}

	return nil
}

// CertifyKeyABI calls the DPE CertifyKey command.
func (c *DPEABI[CurveParameter, Digest, Cert, _, _]) CertifyKeyABI(cmd *CertifyKeyReq[Digest]) (*CertifyKeyResp[CurveParameter, Digest], error) {
	// Define an anonymous struct for the response, because we have to accept the variable-sized certificate.
	// ML-DSA has a different ABI.
	if c.Profile == ProfileMldsa87 {
		respStruct := struct {
			NewContextHandle [16]byte
			DerivedPublicKey CurveParameter // Bad type name but just the size of an ML-DSA 87 pub key.
			CertificateSize  uint32
		}{}

		_, r, err := execCommand(c.transport, c.constants.Codes.CertifyKey, c.Profile, c.constants.LegacyErrorCodes, cmd, &respStruct)
		if err != nil {
			return nil, err
		}

		// Check that the reported cert size makes sense.
		if respStruct.CertificateSize > uint32(CertLen[Cert]()) {
			return nil, fmt.Errorf("DPE reported a %d-byte cert, which was larger than %d", respStruct.CertificateSize, CertLen[Cert]())
		}

		cert := make([]byte, respStruct.CertificateSize)
		if err := binary.Read(r, binary.LittleEndian, &cert); err != nil {
			return nil, err
		}

		return &CertifyKeyResp[CurveParameter, Digest]{
			NewContextHandle:  respStruct.NewContextHandle,
			DerivedPublicKeyX: respStruct.DerivedPublicKey,
			Certificate:       cert,
		}, nil
	}

	// ECC ABI
	respStruct := struct {
		NewContextHandle  [16]byte
		DerivedPublicKeyX CurveParameter
		DerivedPublicKeyY CurveParameter
		CertificateSize   uint32
	}{}

	_, r, err := execCommand(c.transport, c.constants.Codes.CertifyKey, c.Profile, c.constants.LegacyErrorCodes, cmd, &respStruct)
	if err != nil {
		return nil, err
	}

	// Check that the reported cert size makes sense.
	if respStruct.CertificateSize > uint32(CertLen[Cert]()) {
		return nil, fmt.Errorf("DPE reported a %d-byte cert, which was larger than %d", respStruct.CertificateSize, CertLen[Cert]())
	}

	cert := make([]byte, respStruct.CertificateSize)
	if err := binary.Read(r, binary.LittleEndian, &cert); err != nil {
		return nil, err
	}

	return &CertifyKeyResp[CurveParameter, Digest]{
		NewContextHandle:  respStruct.NewContextHandle,
		DerivedPublicKeyX: respStruct.DerivedPublicKeyX,
		DerivedPublicKeyY: respStruct.DerivedPublicKeyY,
		Certificate:       cert,
	}, nil
}

// GetCertificateChainABI calls the DPE GetCertificateChain command.
func (c *DPEABI[_, _, _, _, _]) GetCertificateChainABI() (*GetCertificateChainResp, error) {
	var certs GetCertificateChainResp

	// Initialize request input parameters
	cmd := GetCertificateChainReq{
		Offset: 0,
		Size:   MaxChunkSize,
	}

	for {
		respStruct := struct {
			CertificateSize uint32
		}{}

		_, r, err := execCommand(c.transport, c.constants.Codes.GetCertificateChain, c.Profile, c.constants.LegacyErrorCodes, cmd, &respStruct)
		if errors.Is(err, StatusInvalidArgument) {
			// This indicates that there are no more bytes to be read in certificate chain
			break
		} else if err != nil {
			// This indicates error in processing GetCertificateChain command
			return nil, err
		}

		if respStruct.CertificateSize > MaxChunkSize {
			return nil, fmt.Errorf("DPE reported a %d-byte cert chunk, which was larger than %d", respStruct.CertificateSize, MaxChunkSize)
		}

		chunk := make([]byte, respStruct.CertificateSize)
		if err := binary.Read(r, binary.LittleEndian, &chunk); err != nil {
			return nil, err
		}

		certs.CertificateChain = append(certs.CertificateChain, chunk...)
		if MaxChunkSize > respStruct.CertificateSize {
			break
		}
		// Increment offset in steps of 2048 bytes till end of cert chain
		cmd.Offset += MaxChunkSize
	}

	if len(certs.CertificateChain) == 0 {
		return nil, fmt.Errorf("empty certificate chain returned")
	}
	return &certs, nil
}

// DeriveContextABI calls DPE DeriveContext command.
func (c *DPEABI[_, Digest, Cert, _, _]) DeriveContextABI(cmd *DeriveContextReq[Digest]) (*DeriveContextResp, error) {
	// v0.8 used a dedicated ExtendTci command instead of DeriveContext(Recursive).
	if c.constants.Codes.ExtendTci != 0 && cmd.Flags&Recursive != 0 {
		if cmd.Flags != Recursive {
			return nil, StatusArgumentNotSupported
		}
		extendCmd := struct {
			ContextHandle ContextHandle
			InputData     Digest
		}{
			ContextHandle: cmd.ContextHandle,
			InputData:     cmd.InputData,
		}
		var extendResp struct {
			NewContextHandle ContextHandle
		}
		if _, _, err := execCommand(c.transport, c.constants.Codes.ExtendTci, c.Profile, c.constants.LegacyErrorCodes, extendCmd, &extendResp); err != nil {
			return nil, err
		}
		return &DeriveContextResp{
			NewContextHandle: extendResp.NewContextHandle,
		}, nil
	}

	if !c.constants.SupportsCdiExport && cmd.Flags&(CdiExport|CreateCertificate|AllowNewContextToExport) != 0 {
		return nil, StatusArgumentNotSupported
	}

	flags := cmd.Flags
	// Prior to v0.13, child contexts allowed recursive updates by default and
	// did not define the AllowRecursive opt-in bit.
	if !c.constants.SupportsAllowRecursive {
		flags &^= AllowRecursive
	}

	var wireCmd any
	if c.constants.DeriveHasSvn {
		cmdCopy := *cmd
		cmdCopy.Flags = flags
		wireCmd = &cmdCopy
	} else {
		wireCmd = struct {
			ContextHandle  ContextHandle
			InputData      Digest
			Flags          DeriveContextFlags
			TciType        uint32
			TargetLocality uint32
		}{
			ContextHandle:  cmd.ContextHandle,
			InputData:      cmd.InputData,
			Flags:          flags,
			TciType:        cmd.TciType,
			TargetLocality: cmd.TargetLocality,
		}
	}

	// Define an anonymous struct for the response, because the shape changes if exportCdi is set.
	if flags&CdiExport == CdiExport {
		respStruct := struct {
			NewContextHandle    [16]byte
			ParentContextHandle [16]byte
			ExportedCdi         [32]byte
			CertificateSize     uint32
		}{}
		_, r, err := execCommand(c.transport, c.constants.Codes.DeriveContext, c.Profile, c.constants.LegacyErrorCodes, wireCmd, &respStruct)
		if err != nil {
			return nil, err
		}

		cert := make([]byte, respStruct.CertificateSize)
		if err := binary.Read(r, binary.LittleEndian, &cert); err != nil {
			return nil, err
		}

		return &DeriveContextResp{
			NewContextHandle:    respStruct.NewContextHandle,
			ParentContextHandle: respStruct.ParentContextHandle,
			ExportedCdi:         respStruct.ExportedCdi,
			CertificateSize:     respStruct.CertificateSize,
			NewCertificate:      cert,
		}, nil
	}

	respStruct := struct {
		NewContextHandle    [16]byte
		ParentContextHandle [16]byte
	}{}
	_, _, err := execCommand(c.transport, c.constants.Codes.DeriveContext, c.Profile, c.constants.LegacyErrorCodes, wireCmd, &respStruct)
	if err != nil {
		return nil, err
	}

	resp := &DeriveContextResp{
		NewContextHandle:    respStruct.NewContextHandle,
		ParentContextHandle: respStruct.ParentContextHandle,
	}
	// v0.9 returned the rotated handle for recursive updates in ParentContextHandle.
	if c.constants.RecursiveReturnsInParent && flags&Recursive != 0 &&
		resp.NewContextHandle == DefaultContextHandle && resp.ParentContextHandle != DefaultContextHandle {
		resp.NewContextHandle = resp.ParentContextHandle
		resp.ParentContextHandle = DefaultContextHandle
	}
	return resp, nil
}

// RotateContextABI calls DPE RotateContextHandle command.
func (c *DPEABI[_, Digest, _, _, _]) RotateContextABI(cmd *RotateContextHandleCmd) (*RotatedContextHandle, error) {
	var respStruct RotatedContextHandle

	_, _, err := execCommand(c.transport, c.constants.Codes.RotateContextHandle, c.Profile, c.constants.LegacyErrorCodes, cmd, &respStruct)
	if err != nil {
		return nil, err
	}

	return &respStruct, err
}

// SignABI calls the DPE Sign command.
func (c *DPEABI[_, Digest, _, SignData, Signature]) SignABI(cmd *SignReq[Digest, SignData]) (*SignResp[Signature], error) {
	var respStruct SignResp[Signature]

	_, _, err := execCommand(c.transport, c.constants.Codes.Sign, c.Profile, c.constants.LegacyErrorCodes, cmd, &respStruct)
	if err != nil {
		return nil, err
	}

	return &respStruct, nil
}

// InitializeContext calls the DPE InitializeContext command
func (c *DPEABI[_, _, _, _, _]) InitializeContext(flags InitCtxFlags) (*ContextHandle, error) {
	cmd := InitCtxCmd{flags: flags}
	resp, err := c.InitializeContextABI(&cmd)
	if err != nil {
		return nil, err
	}

	return &resp.Handle, nil
}

// GetProfile calls the DPE GetProfile command
func (c *DPEABI[_, _, _, _, _]) GetProfile() (*GetProfileResp, error) {
	return c.GetProfileABI()
}

// CertifyKey calls the DPE CertifyKey command
func (c *DPEABI[_, Digest, _, _, _]) CertifyKey(handle *ContextHandle, label []byte, format CertifyKeyFormat, flags CertifyKeyFlags) (*CertifiedKey, error) {
	if len(label) != DigestLen[Digest]() {
		return nil, fmt.Errorf("invalid label length")
	}

	l, err := NewDigest[Digest](label)
	if err != nil {
		return nil, err
	}

	cmd := CertifyKeyReq[Digest]{
		ContextHandle: *handle,
		Flags:         flags,
		Label:         l,
		Format:        format,
	}

	resp, err := c.CertifyKeyABI(&cmd)
	if err != nil {
		return nil, err
	}

	key := &CertifiedKey{
		Handle: resp.NewContextHandle,
		Pub: DPEPubKey{
			X: resp.DerivedPublicKeyX.Bytes(),
			Y: resp.DerivedPublicKeyY.Bytes(),
		},
		Certificate: resp.Certificate,
	}

	return key, nil
}

// DestroyContext calls DPE DestroyContext command
func (c *DPEABI[_, _, _, _, _]) DestroyContext(handle *ContextHandle) error {
	cmd := DestroyCtxCmd{
		handle: *handle,
	}

	return c.DestroyContextABI(&cmd)
}

// GetCertificateChain calls DPE GetCertificateChain command
func (c *DPEABI[_, _, _, _, _]) GetCertificateChain() ([]byte, error) {
	resp, err := c.GetCertificateChainABI()
	if err != nil {
		return nil, err
	}

	return resp.CertificateChain, nil
}

// DeriveContext calls DPE DeriveContext command
func (c *DPEABI[_, Digest, _, _, _]) DeriveContext(handle *ContextHandle, inputData []byte, flags DeriveContextFlags, tciType uint32, targetLocality uint32) (*DeriveContextResp, error) {
	if len(inputData) != DigestLen[Digest]() {
		return nil, fmt.Errorf("invalid digest length")
	}

	input, err := NewDigest[Digest](inputData)
	if err != nil {
		return nil, err
	}

	cmd := DeriveContextReq[Digest]{
		ContextHandle:  *handle,
		InputData:      input,
		Flags:          flags,
		TciType:        tciType,
		TargetLocality: targetLocality,
		Svn:            0,
	}
	resp, err := c.DeriveContextABI(&cmd)
	if err != nil {
		return nil, err
	}

	return resp, nil
}

// RotateContextHandle calls DPE RotateContextHandle command
func (c *DPEABI[_, _, _, _, _]) RotateContextHandle(handle *ContextHandle, flags RotateContextHandleFlags) (*ContextHandle, error) {
	cmd := RotateContextHandleCmd{
		Handle: *handle,
		Flags:  flags,
	}
	resp, err := c.RotateContextABI(&cmd)
	if err != nil {
		return nil, err
	}
	return &resp.NewContextHandle, nil
}

// Sign calls DPE Sign command
func (c *DPEABI[_, Digest, _, SignData, Signature]) Sign(handle *ContextHandle, label []byte, flags SignFlags, toBeSigned []byte) (*DPESignedHash, error) {
	dLen := DigestLen[Digest]()
	if len(label) != dLen {
		return nil, fmt.Errorf("invalid label length")
	}

	l, err := NewDigest[Digest](label)
	if err != nil {
		return nil, err
	}

	if len(toBeSigned) != DigestLen[SignData]() {
		return nil, fmt.Errorf("invalid toBeSigned length")
	}

	tbs, err := NewDigest[SignData](toBeSigned)
	if err != nil {
		return nil, err
	}

	cmd := SignReq[Digest, SignData]{
		ContextHandle: *handle,
		Label:         l,
		Flags:         flags,
		ToBeSigned:    tbs,
	}
	resp, signErr := c.SignABI(&cmd)
	if signErr != nil {
		return nil, signErr
	}

	// Handle Signature extraction based on type
	var signedResp *DPESignedHash
	if c.Profile == ProfileMldsa87 {
		// For ML-DSA, Signature is Mldsa87Signature
		sig, ok := any(resp.Signature).(Mldsa87Signature)
		if !ok {
			return nil, fmt.Errorf("failed to cast signature to Mldsa87Signature")
		}
		signedResp = &DPESignedHash{
			Handle:    resp.NewContextHandle,
			Signature: sig[:],
		}
	} else {
		// For ECC, Signature is ECDSASignature[Digest]
		sig, ok := any(resp.Signature).(ECDSASignature[Digest])
		if !ok {
			return nil, fmt.Errorf("failed to cast signature to ECDSASignature")
		}
		signedResp = &DPESignedHash{
			Handle:     resp.NewContextHandle,
			SignatureR: sig.R.Bytes(),
			SignatureS: sig.S.Bytes(),
		}
	}

	return signedResp, nil
}

// SignRaw calls DPE Sign command with raw data
func (c *DPEABI[_, Digest, _, _, Signature]) SignRaw(handle *ContextHandle, label []byte, rawData []byte) (*DPESignedHash, error) {
	if !c.constants.SupportsSignRaw {
		return nil, StatusArgumentNotSupported
	}
	return c.signRaw(handle, label, SignFlagIsRaw, rawData)
}

// SignRawWithContext calls DPE Sign command with raw data and a FIPS 204 context string.
func (c *DPEABI[_, Digest, _, _, Signature]) SignRawWithContext(handle *ContextHandle, label []byte, context []byte, message []byte) (*DPESignedHash, error) {
	if !c.constants.SupportsSignRawCtx {
		return nil, StatusArgumentNotSupported
	}
	if len(context) > 255 {
		return nil, fmt.Errorf("context length %d exceeds maximum of 255 bytes", len(context))
	}
	if len(message) > SignRawMaxSize-1-len(context) {
		return nil, fmt.Errorf("raw data too large")
	}
	rawData := make([]byte, 1+len(context)+len(message))
	rawData[0] = byte(len(context))
	copy(rawData[1:1+len(context)], context)
	copy(rawData[1+len(context):], message)
	return c.signRaw(handle, label, SignFlagIsRaw|SignFlagHasContext, rawData)
}

func (c *DPEABI[_, Digest, _, _, Signature]) signRaw(handle *ContextHandle, label []byte, flags SignFlags, rawData []byte) (*DPESignedHash, error) {
	// Only ML-DSA supports raw signing.
	if c.Profile != ProfileMldsa87 {
		return nil, fmt.Errorf("SignRaw not implemented for this profile")
	}

	dLen := DigestLen[Digest]()
	if len(label) != dLen {
		return nil, fmt.Errorf("invalid label length")
	}

	if len(rawData) > SignRawMaxSize {
		return nil, fmt.Errorf("raw data too large")
	}

	l, err := NewDigest[Digest](label)
	if err != nil {
		return nil, err
	}

	var rawBuf [SignRawMaxSize]byte
	copy(rawBuf[:], rawData)

	cmd := &SignRawCmd[Digest]{
		ContextHandle: *handle,
		Label:         l,
		Flags:         flags,
		Size:          uint32(len(rawData)),
		RawData:       rawBuf,
	}

	respStruct := struct {
		NewContextHandle [16]byte
		Signature        Mldsa87Signature
	}{}
	if _, _, err := execCommand(c.transport, c.constants.Codes.Sign, c.Profile, c.constants.LegacyErrorCodes, cmd, &respStruct); err != nil {
		return nil, err
	}
	return &DPESignedHash{
		Handle:    respStruct.NewContextHandle,
		Signature: respStruct.Signature[:],
	}, nil
}

// ToFlags converts support to the profile-defined support flags format
func (s *Support) ToFlags() uint32 {
	flags := uint32(0)
	if s.Simulation {
		flags |= (1 << 31)
	}
	if s.Recursive {
		flags |= (1 << 30)
	}
	if s.AutoInit {
		flags |= (1 << 29)
	}
	if s.RotateContext {
		flags |= (1 << 27)
	}
	if s.X509 {
		flags |= (1 << 26)
	}
	if s.Csr {
		flags |= (1 << 25)
	}
	if s.IsSymmetric {
		flags |= (1 << 24)
	}
	if s.InternalInfo {
		flags |= (1 << 22)
	}
	if s.InternalDice {
		flags |= (1 << 21)
	}
	if s.RetainParentContext {
		flags |= (1 << 19)
	}
	if s.CdiExport {
		flags |= (1 << 18)
	}
	return flags
}

func CalculateExternalMu(msg []byte, pubKey []byte) []byte {
	tr := make([]byte, 64)
	sha3.ShakeSum256(tr, pubKey)
	mu := make([]byte, 64)
	sh := sha3.NewShake256()
	sh.Write(tr)
	sh.Write([]byte{0, 0})
	sh.Write(msg)
	sh.Read(mu)
	return mu
}

// UpdateContextMeasurement calls the vendor DPE UpdateContextMeasurement command.
// It updates the TCI of the direct child of parentHandle whose tci_type matches tciType,
// using authorization from the parent context handle rather than the child context handle.
func (c *DPEABI[_, Digest, _, _, _]) UpdateContextMeasurement(parentHandle *ContextHandle, inputData []byte, tciType uint32) (*UpdateContextMeasurementResp, error) {
	if !c.constants.SupportsUpdateMeas {
		return nil, StatusInvalidCommand
	}

	if len(inputData) != DigestLen[Digest]() {
		return nil, fmt.Errorf("invalid digest length")
	}

	input, err := NewDigest[Digest](inputData)
	if err != nil {
		return nil, err
	}

	cmd := UpdateContextMeasurementCmd[Digest]{
		ParentContextHandle: *parentHandle,
		InputData:           input,
		Reserved:            0,
		TciType:             tciType,
		ReservedSvn:         0,
	}

	var resp UpdateContextMeasurementResp
	_, _, err = execCommand(c.transport, c.constants.Codes.UpdateContextMeasurement, c.Profile, c.constants.LegacyErrorCodes, cmd, &resp)
	if err != nil {
		return nil, err
	}

	return &resp, nil
}
