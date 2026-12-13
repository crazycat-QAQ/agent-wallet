package core

import (
	"time"
)

const MaxIdentifierBytes = 128

const MaxEnvironmentBytes = 64

const MaxIdempotencyKeyBytes = 256

const MaxOperationResultBytes = 64 << 10

const MaxPageSize = 100

// Shared storage range fits signed 64-bit database integers. Keep the Go
// identifiers unsigned, but reject values a supported integer column cannot hold.
const MaxVersion uint64 = 1<<63 - 1

// Identifiers are opaque, case-sensitive ASCII tokens, not paths. Do not trim or
// normalize an invalid ID into a different valid one. No UUID scheme is imposed.
func ValidToken(value string, maxBytes int) bool {
	if len(value) == 0 || len(value) > maxBytes || !alphaNumeric(value[0]) {
		return false
	}
	for i := 1; i < len(value); i++ {
		c := value[i]
		if !alphaNumeric(c) && c != '-' && c != '_' && c != '.' && c != ':' {
			return false
		}
	}
	return true
}

func alphaNumeric(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

func (id InstanceID) Valid() bool { return ValidToken(string(id), MaxIdentifierBytes) }

func (id WalletID) Valid() bool { return ValidToken(string(id), MaxIdentifierBytes) }

func (id OperationID) Valid() bool {
	return ValidToken(string(id), MaxIdentifierBytes)
}

func ValidTime(t time.Time) bool {
	_, offset := t.Zone()
	return !t.IsZero() && offset == 0 && t.Year() >= 1 && t.Year() <= 9999
}

func (r RecordVersion) Validate() error {
	if r.Version == 0 || uint64(r.Version) > MaxVersion || !ValidTime(r.CreatedAt) || !ValidTime(r.UpdatedAt) || r.UpdatedAt.Before(r.CreatedAt) {
		return ErrInvalidArgument
	}
	return nil
}

func (r RecordVersion) ValidateCreate() error {
	if err := r.Validate(); err != nil {
		return err
	}
	if r.Version != 1 || !r.CreatedAt.Equal(r.UpdatedAt) {
		return ErrInvalidArgument
	}
	return nil
}

// ValidateUpdate is a pure precondition check. The adapter must load current and
// apply the version comparison atomically; calling this alone is not a CAS.
func (r RecordVersion) ValidateUpdate(expected StateVersion, next RecordVersion) error {
	if err := r.Validate(); err != nil {
		return err
	}
	if err := next.Validate(); err != nil {
		return err
	}
	if expected == 0 || uint64(expected) >= MaxVersion {
		return ErrInvalidArgument
	}
	if r.Version != expected || next.Version != expected+1 {
		return ErrVersionConflict
	}
	if !r.CreatedAt.Equal(next.CreatedAt) {
		return ErrImmutableField
	}
	if next.UpdatedAt.Before(r.UpdatedAt) {
		return ErrInvalidArgument
	}
	return nil
}

func (r WalletRef) Validate() error {
	if !r.InstanceID.Valid() || !r.WalletID.Valid() {
		return ErrInvalidArgument
	}
	return nil
}

func (s OperationScope) Validate() error {
	if !s.InstanceID.Valid() || s.WalletID != "" && !s.WalletID.Valid() {
		return ErrInvalidArgument
	}
	return nil
}

func (r OperationRef) Validate() error {
	if err := r.Scope.Validate(); err != nil {
		return err
	}
	if !r.OperationID.Valid() {
		return ErrInvalidArgument
	}
	return nil
}
