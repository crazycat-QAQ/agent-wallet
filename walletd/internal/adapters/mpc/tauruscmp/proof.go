package tauruscmp

import (
	"encoding/binary"
	"math/big"
	"reflect"
	"strings"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/fxamacker/cbor/v2"
)

// The signed message wrapper and Config prohibit tags. CMP's inner CBOR
// proof contains RFC 8949 bignums (tags 2/3), including 2048-bit responses.
var proofDecoder = func() cbor.DecMode {
	opts := decoder.DecOptions()
	opts.TagsMd = cbor.TagsAllowed
	opts.BigIntDec = cbor.BigIntDecodePointer
	opts.DefaultMapType = reflect.TypeFor[map[string]any]()
	mode, e := opts.DecMode()
	if e != nil {
		panic("invalid fixed proof decoder")
	}
	return mode
}()

func preflightProof(data []byte, operation m.OperationKind, round uint64, broadcast bool) error {
	if len(data) == 0 || len(data) > m.MaxPayloadBytes || data[0]>>5 != 5 {
		return core.ErrInvalidMessageEncoding
	}
	var fields map[string]any
	defer func() { eraseProofValue(fields) }()
	// Decode only ordinary containers, never upstream arithmetic types, here.
	if e := proofDecoder.Unmarshal(data, &fields); e != nil {
		return core.ErrInvalidMessageEncoding
	}
	if !boundedProofValue(fields) {
		return core.ErrInvalidMessageEncoding
	}
	if round == 3 && broadcast && (operation == m.Keygen || operation == m.Refresh) {
		for key := range fields {
			if strings.EqualFold(key, "VSSPolynomial") && key != "VSSPolynomial" {
				return core.ErrInvalidMessageEncoding
			}
		}
		vss, ok := fields["VSSPolynomial"].([]byte)
		if !ok || !validExponent(vss, operation == m.Refresh) {
			return core.ErrInvalidMessageEncoding
		}
	}
	return nil
}

// Bounds individual integers before the SDK can exponentiate peer input. The
// caller already bounds the payload, nesting, map sizes and array counts.
func boundedProofValue(value any) bool {
	switch v := value.(type) {
	case map[string]any:
		for key, item := range v {
			if len(key) == 0 || len(key) > 64 || !boundedProofValue(item) {
				return false
			}
		}
		return true
	case []any:
		for _, item := range v {
			if !boundedProofValue(item) {
				return false
			}
		}
		return true
	case []byte:
		return len(v) <= 1024
	case *big.Int:
		return v != nil && v.BitLen() <= 8192
	case uint64, int64, bool:
		return true
	default:
		return false
	}
}

// Release copies created by structural inspection. The original wire remains
// intact for Taurus verification and transcript hashing.
func eraseProofValue(value any) {
	switch v := value.(type) {
	case map[string]any:
		for _, item := range v {
			eraseProofValue(item)
		}
		clear(v)
	case []any:
		for _, item := range v {
			eraseProofValue(item)
		}
		clear(v)
	case []byte:
		clear(v)
	case *big.Int:
		if v != nil {
			clear(v.Bits())
		}
	case cbor.Tag:
		eraseProofValue(v.Content)
	}
}

// Exponent.UnmarshalBinary allocates its point slice from the four-byte prefix
// before decoding the inner array. Validate both counts at the 2-of-2 boundary.
func validExponent(raw []byte, refresh bool) bool {
	count := 2
	if refresh {
		count = 1
	}
	if len(raw) < 5 || binary.BigEndian.Uint32(raw) != uint32(count) {
		return false
	}
	var body struct {
		IsConstant   bool
		Coefficients [][]byte
	}
	if decoder.Unmarshal(raw[4:], &body) != nil || body.IsConstant != refresh || len(body.Coefficients) != count {
		return false
	}
	for _, point := range body.Coefficients {
		if len(point) != 33 || (point[0] != 2 && point[0] != 3) {
			return false
		}
	}
	return true
}
