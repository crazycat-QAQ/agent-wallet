// Package canonicalcbor implements the fixed CBOR message profile and typed
// canonical encoding/hashing. It does not sign or authenticate messages.
package canonicalcbor

import (
	"bytes"
	"errors"

	"github.com/fxamacker/cbor/v2"
)

// These are admission limits, not allocations or protocol field constraints.
// Message-specific bounds and required fields belong to the subsequent DTOs.
const (
	maxEncodedBytes  = 64 << 10
	maxNestedLevels  = 16
	maxArrayElements = 1024
	maxMapPairs      = 128
)

var (
	errInvalidCBOR = errors.New("INVALID_CBOR")
	errCBORProfile = errors.New("CBOR_PROFILE_UNAVAILABLE")
)

// Keep the library modes private. In particular, DecMode alone does not enforce
// canonical encodings, and EncMode alone is not a safe arbitrary-object signer.
// The modes are immutable and can be shared by concurrent typed codecs.
type modes struct {
	enc cbor.EncMode
	dec cbor.DecMode
}

func newModes() (modes, error) {
	// CanonicalEncOptions is RFC 7049 length-first map-key ordering, retained in
	// RFC 8949 section 4.2.3. Do not silently replace it with CoreDetEncOptions.
	encode := cbor.CanonicalEncOptions()
	encode.TagsMd = cbor.TagsForbidden
	encode.NilContainers = cbor.NilContainerAsNull
	encode.BinaryMarshaler = cbor.BinaryMarshalerNone
	encode.TextMarshaler = cbor.TextMarshalerNone
	enc, err := encode.EncMode()
	if err != nil {
		return modes{}, errCBORProfile
	}
	dec, err := (cbor.DecOptions{
		DupMapKey:           cbor.DupMapKeyEnforcedAPF,
		MaxNestedLevels:     maxNestedLevels,
		MaxArrayElements:    maxArrayElements,
		MaxMapPairs:         maxMapPairs,
		IndefLength:         cbor.IndefLengthForbidden,
		TagsMd:              cbor.TagsForbidden,
		IntDec:              cbor.IntDecConvertNone,
		ExtraReturnErrors:   cbor.ExtraDecErrorUnknownField,
		UTF8:                cbor.UTF8RejectInvalid,
		FieldNameMatching:   cbor.FieldNameMatchingCaseSensitive,
		MapKeyByteString:    cbor.MapKeyByteStringForbidden,
		FieldNameByteString: cbor.FieldNameByteStringForbidden,
		ByteStringToString:  cbor.ByteStringToStringForbidden,
		ByteStringToTime:    cbor.ByteStringToTimeForbidden,
		BignumTag:           cbor.BignumTagForbidden,
		NaN:                 cbor.NaNDecodeForbidden,
		Inf:                 cbor.InfDecodeForbidden,
		BinaryUnmarshaler:   cbor.BinaryUnmarshalerNone,
		TextUnmarshaler:     cbor.TextUnmarshalerNone,
	}).DecMode()
	if err != nil {
		return modes{}, errCBORProfile
	}
	return modes{enc: enc, dec: dec}, nil
}

// validate checks one complete, bounded CBOR item without publishing decoded
// values. The temporary generic tree is ONLY for wire validation; it must never
// become application input or a signing DTO. Future typed decode must validate
// first, then decode into a fresh DTO and publish it only on complete success.
// Unknown fields and required fields need that message-specific DTO boundary.
func (m modes) validate(data []byte) error {
	return m.validateBounded(data, maxEncodedBytes)
}

// Separate typed formats may have their own reviewed byte bound. The frozen
// identity profile continues to use exactly maxEncodedBytes via validate.
func (m modes) validateBounded(data []byte, maxBytes int) error {
	if m.enc == nil || m.dec == nil {
		return errCBORProfile
	}
	if len(data) == 0 || len(data) > maxBytes {
		return errInvalidCBOR
	}
	var value any
	if err := m.dec.Unmarshal(data, &value); err != nil {
		return errInvalidCBOR
	}
	if !allowedValue(value) {
		return errInvalidCBOR
	}
	// The library accepts non-minimal integers/lengths and unsorted maps even
	// with strict options. Re-encoding a lossless tree detects these forms at
	// every nesting level without implementing a second CBOR parser.
	canonical, err := m.enc.Marshal(value)
	if err != nil || !bytes.Equal(canonical, data) {
		return errInvalidCBOR
	}
	return nil
}

// The profile admits integer, text, byte-string, bool, null, array and map values.
// All floats (including integral ones), undefined, custom simple values and
// negative integers outside int64 are rejected. Positive integers retain uint64
// precision. Protocol big integers will use explicit DTO strings/bytes, not tags.
func allowedValue(value any) bool {
	switch v := value.(type) {
	case nil, bool, uint64, int64, string, []byte:
		return true
	case []any:
		for _, item := range v {
			if !allowedValue(item) {
				return false
			}
		}
		return true
	case map[any]any:
		for key, item := range v {
			switch key.(type) {
			case uint64, int64, string:
			default:
				return false
			}
			if !allowedValue(item) {
				return false
			}
		}
		return true
	default:
		return false
	}
}
