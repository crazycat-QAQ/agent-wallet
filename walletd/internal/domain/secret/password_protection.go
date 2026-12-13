package secret

import (
	"encoding/binary"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
)

const Argon2Version uint8 = 0x13

const MinArgonMemoryKiB uint32 = 64 * 1024

const MaxArgonMemoryKiB uint32 = 256 * 1024

const MinArgonIterations uint32 = 3

const MaxArgonIterations uint32 = 6

const MaxArgonParallelism uint8 = 4

const MaxPasswordBytes = 1024

const argonParametersBytes = 12

// Argon2idParameters is public, versioned envelope metadata, never a password
// verifier. Limits are checked BEFORE invoking the memory-hard implementation.
type Argon2idParameters struct {
	Version     uint8
	MemoryKiB   uint32
	Iterations  uint32
	Parallelism uint8
	KeyBytes    uint8
}

func DefaultArgon2idParameters() Argon2idParameters {
	return Argon2idParameters{Argon2Version, 128 * 1024, 3, 4, DataKeyBytes}
}

func (p Argon2idParameters) Validate() error {
	if p.Version != Argon2Version {
		return domaincore.ErrUnsupportedEnvelope
	}
	if p.MemoryKiB < MinArgonMemoryKiB || p.MemoryKiB > MaxArgonMemoryKiB || p.Iterations < MinArgonIterations || p.Iterations > MaxArgonIterations || p.Parallelism == 0 || p.Parallelism > MaxArgonParallelism || p.KeyBytes != DataKeyBytes {
		return domaincore.ErrInvalidEnvelope
	}
	// Reject encodings that ask Argon2 to round its working memory down.
	if p.MemoryKiB%(4*uint32(p.Parallelism)) != 0 {
		return domaincore.ErrInvalidEnvelope
	}
	return nil
}

// MarshalBinary encodes profile version 1, Argon2 version, uint32be memory/time,
// and uint8 lanes/output bytes. No unknown fields, trailing bytes or defaults.
func (p Argon2idParameters) MarshalBinary() ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	b := make([]byte, argonParametersBytes)
	b[0] = 1
	b[1] = p.Version
	binary.BigEndian.PutUint32(b[2:6], p.MemoryKiB)
	binary.BigEndian.PutUint32(b[6:10], p.Iterations)
	b[10] = p.Parallelism
	b[11] = p.KeyBytes
	return b, nil
}

func ParseArgon2idParameters(b []byte) (Argon2idParameters, error) {
	if len(b) != argonParametersBytes {
		return Argon2idParameters{}, domaincore.ErrInvalidEnvelope
	}
	if b[0] != 1 {
		return Argon2idParameters{}, domaincore.ErrUnsupportedEnvelope
	}
	p := Argon2idParameters{b[1], binary.BigEndian.Uint32(b[2:6]), binary.BigEndian.Uint32(b[6:10]), b[10], b[11]}
	if err := p.Validate(); err != nil {
		return Argon2idParameters{}, err
	}
	return p, nil
}

// Requests are internal crypto inputs, never public API/config DTOs. The caller
// owns and clears Password; protectors only borrow it during the operation.
type WrapKeyRequest struct {
	Password SecretBytes
	Context  KeyWrapContext
}

type UnwrapKeyRequest struct {
	Password SecretBytes
	Context  KeyWrapContext
}
