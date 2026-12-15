// Licensed under the Apache-2.0 license

package client

import "fmt"

// Status is a DPE status code
type Status uint32

// DPE status codes per the TCG DPE Specification, Section 5.11 (values 0-7)
// and the OCP "Server iRoT Profile for DPE" v0.13.0 (values 0x80+).
const (
	// TCG DPE Specification
	StatusInternalError          Status = 0x1
	StatusInvalidCommand         Status = 0x2
	StatusInvalidArgument        Status = 0x3
	StatusSessionExhausted       Status = 0x4
	StatusInitializationSeedLock Status = 0x5
	StatusOutOfMemory            Status = 0x6
	StatusCancelledCommand       Status = 0x7

	// OCP iRoT Profile for DPE
	StatusInvalidHandle         Status = 0x80
	StatusInvalidLocality       Status = 0x81
	StatusHandleDefined         Status = 0x82
	StatusArgumentNotSupported  Status = 0x83
	StatusAlreadyInitialized    Status = 0x84
	StatusInvalidParentLocality Status = 0x85

	// Vendor-defined (continuation of 0x80 range)
	StatusMaxTCIs Status = 0x91

	// Compound error bases
	StatusPlatformError   Status = 0x01000000
	StatusCryptoError     Status = 0x02000000
	StatusValidationError Status = 0x03000000

	compoundErrorMask Status = 0xFF000000
)

// Legacy wire status codes used by DPE profile versions <= 0.12 (before OCP v0.13 error renumbering).
const (
	legacyStatusArgumentNotSupported uint32 = 0x4
	legacyStatusInvalidHandle        uint32 = 0x1000
	legacyStatusInvalidLocality      uint32 = 0x1001
	legacyStatusMaxTCIs              uint32 = 0x1003
	legacyStatusPlatformError        uint32 = 0x1004
	legacyStatusCryptoError          uint32 = 0x1005
	legacyStatusHashError            uint32 = 0x1006
	legacyStatusRandError            uint32 = 0x1007
)

// normalizeStatus translates wire status codes into canonical Status values.
// For profile versions <= 0.12 (legacy == true), legacy status codes are mapped
// to their canonical OCP v0.13+ equivalents.
func normalizeStatus(raw uint32, legacy bool) Status {
	if !legacy {
		return Status(raw)
	}
	switch raw {
	case legacyStatusArgumentNotSupported:
		return StatusArgumentNotSupported
	case legacyStatusInvalidHandle:
		return StatusInvalidHandle
	case legacyStatusInvalidLocality:
		return StatusInvalidLocality
	case legacyStatusMaxTCIs:
		return StatusMaxTCIs
	case legacyStatusPlatformError:
		return StatusPlatformError
	case legacyStatusCryptoError, legacyStatusHashError, legacyStatusRandError:
		return StatusCryptoError
	default:
		return Status(raw)
	}
}

// Is supports matching compound status codes (which OR a detail code into the
// lower 24 bits) against their base Status constant via errors.Is.
func (s Status) Is(target error) bool {
	t, ok := target.(Status)
	if !ok {
		return false
	}
	if s == t {
		return true
	}
	switch t {
	case StatusPlatformError, StatusCryptoError, StatusValidationError:
		return s&compoundErrorMask == t
	default:
		return false
	}
}

// Error returns an informational string for all DPE error codes
func (s Status) Error() string {
	switch s {
	case StatusInternalError:
		return "error internal to DPE"
	case StatusInvalidCommand:
		return "command ID is invalid"
	case StatusInvalidArgument:
		return "argument is invalid"
	case StatusSessionExhausted:
		return "session exhausted"
	case StatusInitializationSeedLock:
		return "initialization seed locked"
	case StatusOutOfMemory:
		return "out of memory"
	case StatusCancelledCommand:
		return "cancelled command"
	case StatusInvalidHandle:
		return "contextHandle does not exist"
	case StatusInvalidLocality:
		return "Hardware Locality does not exist"
	case StatusHandleDefined:
		return "handle already defined"
	case StatusArgumentNotSupported:
		return "argument is not supported by this profile, implementation, or integration"
	case StatusAlreadyInitialized:
		return "already initialized"
	case StatusInvalidParentLocality:
		return "Parent ContextHandle does not exist in the caller's locality"
	case StatusMaxTCIs:
		return "maximum number of TCIs have been created"
	case StatusPlatformError:
		return "error internal to platform"
	case StatusCryptoError:
		return "cryptography error"
	case StatusValidationError:
		return "validation error"
	default:
		switch s & compoundErrorMask {
		case StatusPlatformError:
			return fmt.Sprintf("error internal to platform (0x%08x)", uint32(s))
		case StatusCryptoError:
			return fmt.Sprintf("cryptography error (0x%08x)", uint32(s))
		case StatusValidationError:
			return fmt.Sprintf("validation error (0x%08x)", uint32(s))
		default:
			return fmt.Sprintf("unrecognized status code 0x%0x", uint32(s))
		}
	}
}
