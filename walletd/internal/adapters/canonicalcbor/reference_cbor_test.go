package canonicalcbor

// TEST ONLY. A separate, standard-library-only reader/writer for the closed
// uint/text/bytes/bool/null/array/uint-key-map subset in the shared v1 corpus.
// It never calls fxamacker, modes, DTO conversion, or the production decoder.
// It is not a general CBOR library and is never linked into walletd.
import (
	"bytes"
	"encoding/binary"
	"errors"
	"sort"
	"unicode/utf8"
)

type referenceMap map[uint64]any

var errReferenceCBOR = errors.New("invalid reference CBOR")

func referenceHead(major byte, n uint64) []byte {
	if n < 24 {
		return []byte{major<<5 | byte(n)}
	}
	for _, width := range []int{1, 2, 4, 8} {
		if width == 8 || n < uint64(1)<<(8*width) {
			tag := map[int]byte{1: 24, 2: 25, 4: 26, 8: 27}[width]
			out := make([]byte, 1+width)
			out[0] = major<<5 | tag
			for i := width; i > 0; i-- {
				out[i], n = byte(n), n>>8
			}
			return out
		}
	}
	panic("unreachable reference width")
}

func referenceEncode(v any) ([]byte, error) {
	switch v := v.(type) {
	case uint64:
		return referenceHead(0, v), nil
	case []byte:
		return append(referenceHead(2, uint64(len(v))), v...), nil
	case string:
		if !utf8.ValidString(v) {
			return nil, errReferenceCBOR
		}
		return append(referenceHead(3, uint64(len(v))), v...), nil
	case nil:
		return []byte{0xf6}, nil
	case bool:
		if v {
			return []byte{0xf5}, nil
		}
		return []byte{0xf4}, nil
	case []any:
		out := referenceHead(4, uint64(len(v)))
		for _, child := range v {
			b, e := referenceEncode(child)
			if e != nil {
				return nil, e
			}
			out = append(out, b...)
		}
		return out, nil
	case referenceMap:
		keys := make([]uint64, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		// For unsigned integer keys, numeric order is length-first byte order.
		sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
		out := referenceHead(5, uint64(len(keys)))
		for _, k := range keys {
			out = append(out, referenceHead(0, k)...)
			b, e := referenceEncode(v[k])
			if e != nil {
				return nil, e
			}
			out = append(out, b...)
		}
		return out, nil
	default:
		return nil, errReferenceCBOR
	}
}

type referenceReader struct {
	data []byte
	at   int
}

func (r *referenceReader) take(n uint64) ([]byte, error) {
	if n > uint64(len(r.data)-r.at) {
		return nil, errReferenceCBOR
	}
	b := r.data[r.at : r.at+int(n)]
	r.at += int(n)
	return b, nil
}

func (r *referenceReader) value(depth int) (any, error) {
	if depth > 16 {
		return nil, errReferenceCBOR
	}
	b, e := r.take(1)
	if e != nil {
		return nil, e
	}
	major, ai := b[0]>>5, b[0]&31
	if major == 7 {
		switch ai {
		case 20:
			return false, nil
		case 21:
			return true, nil
		case 22:
			return nil, nil
		}
		return nil, errReferenceCBOR // floats, undefined and custom simple values.
	}
	if major != 0 && major != 2 && major != 3 && major != 4 && major != 5 {
		return nil, errReferenceCBOR
	}
	n := uint64(ai)
	if ai >= 24 {
		if ai > 27 {
			return nil, errReferenceCBOR
		}
		width := uint64(1) << (ai - 24)
		data, e := r.take(width)
		if e != nil {
			return nil, e
		}
		var padded [8]byte
		copy(padded[8-len(data):], data)
		n = binary.BigEndian.Uint64(padded[:])
		if !bytes.Equal(referenceHead(major, n), append([]byte{b[0]}, data...)) {
			return nil, errReferenceCBOR
		}
	}
	switch major {
	case 0:
		return n, nil
	case 2, 3:
		data, e := r.take(n)
		if e != nil {
			return nil, e
		}
		if major == 2 {
			return bytes.Clone(data), nil
		}
		if !utf8.Valid(data) {
			return nil, errReferenceCBOR
		}
		return string(data), nil
	case 4:
		if n > 1024 {
			return nil, errReferenceCBOR
		}
		v := make([]any, int(n))
		for i := range v {
			v[i], e = r.value(depth + 1)
			if e != nil {
				return nil, e
			}
		}
		return v, nil
	case 5:
		if n > 128 {
			return nil, errReferenceCBOR
		}
		v := make(referenceMap, int(n))
		for i := uint64(0); i < n; i++ {
			key, e := r.value(depth + 1)
			if e != nil {
				return nil, e
			}
			k, ok := key.(uint64)
			if !ok {
				return nil, errReferenceCBOR
			}
			if _, exists := v[k]; exists {
				return nil, errReferenceCBOR
			}
			child, e := r.value(depth + 1)
			if e != nil {
				return nil, e
			}
			v[k] = child
		}
		return v, nil
	}
	return nil, errReferenceCBOR
}

func referenceDecode(data []byte) (any, error) {
	if len(data) == 0 || len(data) > 64<<10 {
		return nil, errReferenceCBOR
	}
	r := referenceReader{data: data}
	v, e := r.value(0)
	if e != nil || r.at != len(data) {
		return nil, errReferenceCBOR
	}
	b, e := referenceEncode(v)
	if e != nil || !bytes.Equal(b, data) {
		return nil, errReferenceCBOR
	}
	return v, nil
}
