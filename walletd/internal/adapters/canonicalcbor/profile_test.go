package canonicalcbor

import (
	"bytes"
	"encoding/hex"
	"math"
	"reflect"
	"sync"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

func testModes(t testing.TB) modes {
	t.Helper()
	m, err := newModes()
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Wire-profile fixtures only: these are not the future signed-message schemas
// or Domain Golden Vectors. Expected bytes follow RFC 8949 examples/major types.
func TestCanonicalProfileVectors(t *testing.T) {
	m := testModes(t)
	cases := []struct {
		name  string
		value any
		hex   string
	}{
		{"zero", uint64(0), "00"},
		{"small-integer", uint64(23), "17"},
		{"one-byte-argument", uint64(24), "1818"},
		{"hundred", uint64(100), "1864"},
		{"two-byte-argument", uint64(256), "190100"},
		{"max-uint64", uint64(math.MaxUint64), "1bffffffffffffffff"},
		{"min-int64", int64(math.MinInt64), "3b7fffffffffffffff"},
		{"unicode", "水", "63e6b0b4"},
		{"bytes", []byte{0, 0xff}, "4200ff"},
		{"empty-bytes", []byte{}, "40"},
		{"nil-bytes", []byte(nil), "f6"},
		{"empty-array", []any{}, "80"},
		{"nil-array", []any(nil), "f6"},
		{"empty-map", map[any]any{}, "a0"},
		{"nil-map", map[any]any(nil), "f6"},
		{"bool-null-array", []any{false, true, nil}, "83f4f5f6"},
		{"text-map", map[string]any{"amount": uint64(100), "to": "alice"}, "a262746f65616c69636566616d6f756e741864"},
		// Length-first sorts the one-byte key -1 before the two-byte key 24.
		// Core deterministic bytewise ordering would produce different bytes.
		{"length-first-map", map[any]any{uint64(24): "a", int64(-1): "b"}, "a220616218186161"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			want := unhex(t, tc.hex)
			got, err := m.enc.Marshal(tc.value)
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("encoding = %x, %v; want %x", got, err, want)
			}
			if err := m.validate(want); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestRejectNonCanonicalAndUnsupportedInput(t *testing.T) {
	m := testModes(t)
	cases := map[string]string{
		"empty":                     "",
		"truncated-integer":         "18",
		"truncated-text":            "6261",
		"trailing-item":             "0001",
		"trailing-garbage":          "00ff",
		"reserved-argument":         "1c",
		"non-minimal-uint8":         "1801",
		"non-minimal-uint16":        "190001",
		"non-minimal-uint32":        "1a00000001",
		"non-minimal-uint64":        "1b0000000000000001",
		"non-minimal-negative":      "3800",
		"non-minimal-string":        "780161",
		"non-minimal-bytes":         "580100",
		"non-minimal-array":         "980100",
		"non-minimal-map":           "b8010100",
		"unordered-map":             "a202000100",
		"bytewise-not-length-first": "a218186161206162",
		"nested-unordered-map":      "81a202000100",
		"duplicate-key":             "a201000101",
		"duplicate-nested-key":      "81a201000101",
		"duplicate-key-width":       "a20100180101",
		"indefinite-map":            "bf0100ff",
		"indefinite-array":          "9f00ff",
		"indefinite-bytes":          "5f4100ff",
		"indefinite-text":           "7f6161ff",
		"tag-time":                  "c100",
		"tag-bignum":                "c249010000000000000000",
		"tag-embedded-cbor":         "d8184100",
		"tag-self-described":        "d9d9f700",
		"tag-nested":                "81c100",
		"invalid-utf8":              "61ff",
		"invalid-utf8-key":          "a161ff00",
		"invalid-utf8-nested":       "81a10161ff",
		"float16-integral":          "f95640",
		"float32-integral":          "fa42c80000",
		"float64-integral":          "fb4059000000000000",
		"float-negative-zero":       "f98000",
		"float-nested":              "a101f90000",
		"nan":                       "f97e00",
		"infinity":                  "f97c00",
		"negative-infinity":         "f9fc00",
		"undefined":                 "f7",
		"undefined-nested":          "81f7",
		"simple-value":              "e0",
		"simple-value-32":           "f820",
		"non-minimal-bool":          "f814",
		"byte-string-key":           "a1416100",
		"boolean-key":               "a1f500",
		"null-key":                  "a1f600",
		"array-key":                 "a18000",
		"negative-outside-int64":    "3b8000000000000000",
		"declared-huge-bytes":       "5bffffffffffffffff",
		"declared-huge-array":       "9bffffffffffffffff",
		"declared-huge-map":         "bbffffffffffffffff",
	}
	for name, wire := range cases {
		t.Run(name, func(t *testing.T) {
			input := unhex(t, wire)
			before := bytes.Clone(input)
			if err := m.validate(input); err != errInvalidCBOR {
				t.Fatalf("got %v, want stable rejection", err)
			}
			if !bytes.Equal(input, before) {
				t.Fatal("validator modified caller input")
			}
		})
	}
	if err := (modes{}).validate([]byte{0}); err != errCBORProfile {
		t.Fatalf("uninitialized profile: %v", err)
	}
}

func TestCanonicalValidationComplementsLibraryMode(t *testing.T) {
	m := testModes(t)
	// Strict library options intentionally accept these valid CBOR encodings.
	// The separate byte-for-byte canonical check is required for this profile.
	for _, wire := range []string{"1801", "a202000100"} {
		var value any
		b := unhex(t, wire)
		if err := m.dec.Unmarshal(b, &value); err != nil {
			t.Fatal(err)
		}
		if err := m.validate(b); err != errInvalidCBOR {
			t.Fatal("non-canonical input admitted")
		}
	}
}

func TestStrictTypedDecodeOptions(t *testing.T) {
	m := testModes(t)
	// Test-only DTOs demonstrate field matching; no protocol field IDs are set.
	type child struct {
		Value uint64 `cbor:"1,keyasint"`
	}
	type fixture struct {
		Sequence uint64 `cbor:"1,keyasint"`
		Payload  []byte `cbor:"2,keyasint"`
		Child    child  `cbor:"3,keyasint"`
	}
	good := unhex(t, "a3011bffffffffffffffff024200ff03a10101")
	if err := m.validate(good); err != nil {
		t.Fatal(err)
	}
	var got fixture
	if err := m.dec.Unmarshal(good, &got); err != nil || got.Sequence != math.MaxUint64 || !bytes.Equal(got.Payload, []byte{0, 0xff}) || got.Child.Value != 1 {
		t.Fatalf("integer/byte-string decode: %#v, %v", got, err)
	}
	for name, wire := range map[string]string{
		"unknown-field":        "a201000400",
		"unknown-nested-field": "a103a10200",
		"negative-uint":        "a10120",
		"text-as-uint":         "a10163313030",
		"bytes-as-uint":        "a1014101",
		"text-as-bytes":        "a1026161",
	} {
		t.Run(name, func(t *testing.T) {
			input := unhex(t, wire)
			if err := m.validate(input); err != nil {
				t.Fatalf("expected valid wire profile before DTO check: %v", err)
			}
			// The library may fill some fields before returning an error. Only
			// decode into a fresh temporary; never publish it on failure.
			var candidate fixture
			if err := m.dec.Unmarshal(input, &candidate); err == nil {
				t.Fatal("invalid DTO accepted")
			}
		})
	}
	type textField struct {
		Value string `cbor:"value"`
	}
	for _, wire := range []string{
		"a16556616c75656178", // Value, not value
		"a14576616c75656178", // byte-string field name
		"a16576616c75654178", // byte-string field value
	} {
		var candidate textField
		if err := m.dec.Unmarshal(unhex(t, wire), &candidate); err == nil {
			t.Fatal("case/type coercion accepted")
		}
	}
}

func TestProfileResourceBounds(t *testing.T) {
	m := testModes(t)
	array := make([]any, maxArrayElements)
	object := make(map[uint64]any, maxMapPairs)
	for i := range maxMapPairs {
		object[uint64(i)] = nil
	}
	for _, value := range []any{array, object, bytes.Repeat([]byte{0}, maxEncodedBytes-3)} {
		wire, err := m.enc.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if err := m.validate(wire); err != nil {
			t.Fatalf("boundary rejected (%d bytes): %v", len(wire), err)
		}
	}
	object[uint64(maxMapPairs)] = nil
	for _, value := range []any{append(array, nil), object, bytes.Repeat([]byte{0}, maxEncodedBytes-2)} {
		wire, err := m.enc.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if err := m.validate(wire); err != errInvalidCBOR {
			t.Fatal("oversized value accepted")
		}
	}
	for _, depth := range []int{maxNestedLevels, maxNestedLevels + 1} {
		wire := append(bytes.Repeat([]byte{0x81}, depth), 0)
		err := m.validate(wire)
		if (depth == maxNestedLevels && err != nil) || (depth > maxNestedLevels && err != errInvalidCBOR) {
			t.Fatalf("depth %d: %v", depth, err)
		}
	}
}

func TestModesConcurrentUse(t *testing.T) {
	m := testModes(t)
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for range 20 {
				value := map[uint64]any{2: "message", 1: uint64(math.MaxUint64)}
				wire, err := m.enc.Marshal(value)
				if err != nil || m.validate(wire) != nil {
					t.Error("concurrent encoding/validation failed")
					return
				}
				var got map[uint64]any
				if err := m.dec.Unmarshal(wire, &got); err != nil || !reflect.DeepEqual(value, got) {
					t.Error("concurrent decoding failed")
					return
				}
			}
		})
	}
	wg.Wait()
}

func TestTagsAndInvalidTextCannotEnterProfile(t *testing.T) {
	m := testModes(t)
	if _, err := m.enc.Marshal(cbor.Tag{Number: 1, Content: uint64(0)}); err == nil {
		t.Fatal("tag encoding accepted")
	}
	// The upstream encoder can encode invalid Go strings. Admission must also
	// validate generated bytes before a future typed codec publishes them.
	wire, err := m.enc.Marshal(string([]byte{0xff}))
	if err != nil {
		t.Fatal(err)
	}
	if err := m.validate(wire); err != errInvalidCBOR {
		t.Fatal("invalid UTF-8 encoded output accepted")
	}
}

func FuzzCanonicalProfile(f *testing.F) {
	m := testModes(f)
	for _, wire := range []string{"00", "1801", "a201000101", "a20118640265616c696365", "81f7", "f95640", "d9d9f700", "1bffffffffffffffff", "a220616218186161"} {
		f.Add(unhex(f, wire))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		err := m.validate(data)
		if err != nil {
			if err != errInvalidCBOR {
				t.Fatalf("unexpected error: %v", err)
			}
			return
		}
		if len(data) == 0 || len(data) > maxEncodedBytes {
			t.Fatal("invalid size admitted")
		}
		var value any
		if err := m.dec.Unmarshal(data, &value); err != nil || !allowedValue(value) {
			t.Fatal("invalid value admitted")
		}
		canonical, err := m.enc.Marshal(value)
		if err != nil || !bytes.Equal(data, canonical) {
			t.Fatal("non-canonical input admitted")
		}
	})
}
