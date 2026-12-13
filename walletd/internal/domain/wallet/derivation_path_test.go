package wallet_test

import (
	"encoding/json"
	"errors"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	walletmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"reflect"
	"strings"
	"testing"
)

func TestDerivationPathCanonicalRoundTrip(t *testing.T) {
	cases := []struct {
		text    string
		indices []uint32
	}{
		{"m", nil},
		{"m/0", []uint32{0}},
		{"m/0'", []uint32{1 << 31}},
		{"m/44'/60'/0'/0/0", []uint32{1<<31 | 44, 1<<31 | 60, 1 << 31, 0, 0}},
		{"m/2147483647/2147483647'", []uint32{1<<31 - 1, 1<<32 - 1}},
	}
	for _, tc := range cases {
		t.Run(tc.text, func(t *testing.T) {
			path, err := walletmodel.ParseDerivationPath(tc.text)
			if err != nil || path.Validate() != nil || path.String() != tc.text || path.Depth() != len(tc.indices) || path.IsRoot() != (len(tc.indices) == 0) {
				t.Fatal("canonical path did not parse")
			}
			indices, err := path.Indices()
			if err != nil || !reflect.DeepEqual(indices, tc.indices) {
				t.Fatal("path components differ")
			}
			built, err := walletmodel.DerivationPathFromIndices(tc.indices)
			if err != nil || built != path {
				t.Fatal("encoded indices changed the canonical path")
			}
			encoded, err := json.Marshal(path)
			var decoded walletmodel.DerivationPath
			if err != nil || json.Unmarshal(encoded, &decoded) != nil || decoded != path {
				t.Fatal("JSON path round trip differs")
			}
			text, err := path.MarshalText()
			if err != nil || decoded.UnmarshalText(text) != nil || decoded != path {
				t.Fatal("text path round trip differs")
			}
		})
	}
}

func TestDerivationPathRejectsAliasesAndBounds(t *testing.T) {
	for _, input := range []string{
		"", "M", "/0", "0/1", "m/", "m//0", "m/0/", "mm/0", "m0/1",
		" m/0", "m /0", "m/ 0", "m/0 ", "m/0\n", "m/0\x00", "m/0\t",
		"m/-1", "m/-0", "m/+0", "m/00", "m/01'", "m/0x01", "m/1.0", "m/1e2",
		"m/0h", "m/0H", "m/'", "m/0''", "m/０", "m/0’", "m／0", "m/0/..",
		"m/2147483648", "m/2147483648'", "m/4294967295", "m/99999999999999999999",
		"m/" + strings.Repeat("1", walletmodel.MaxDerivationPathBytes),
		"m" + strings.Repeat("/0", walletmodel.MaxDerivationDepth+1),
	} {
		path, err := walletmodel.ParseDerivationPath(input)
		if !errors.Is(err, domaincore.ErrInvalidArgument) || path != (walletmodel.DerivationPath{}) {
			t.Fatal("invalid path was accepted or returned a nonzero result")
		}
		if err.Error() != "INVALID_ARGUMENT" {
			t.Fatal("path error includes caller input")
		}
	}
	maximum := "m" + strings.Repeat("/2147483647'", walletmodel.MaxDerivationDepth)
	path, err := walletmodel.ParseDerivationPath(maximum)
	if err != nil || path.Depth() != walletmodel.MaxDerivationDepth || len(maximum) != walletmodel.MaxDerivationPathBytes {
		t.Fatal("maximum standard path rejected")
	}
	if path, err := walletmodel.DerivationPathFromIndices(make([]uint32, walletmodel.MaxDerivationDepth+1)); err == nil || path.Validate() == nil {
		t.Fatal("builder bypassed the depth bound")
	}
}

func TestDerivationPathOwnsRepresentationAndRejectsMissingRoot(t *testing.T) {
	var missing walletmodel.DerivationPath
	if missing.Validate() == nil || missing.IsRoot() {
		t.Fatal("zero path became an implicit root")
	}
	if indices, err := missing.Indices(); err != domaincore.ErrInvalidArgument || indices != nil {
		t.Fatal("missing path yielded an implicit root index sequence")
	}
	if _, err := json.Marshal(missing); err == nil {
		t.Fatal("invalid path was encoded")
	}
	indices := []uint32{1<<31 | 44, 1<<31 | 60, 1 << 31, 0, 7}
	path, err := walletmodel.DerivationPathFromIndices(indices)
	if err != nil {
		t.Fatal(err)
	}
	copy := path
	indices[0] = 0
	borrow, err := path.Indices()
	if err != nil {
		t.Fatal(err)
	}
	borrow[1] = 0
	text, _ := path.MarshalText()
	text[0] = 'x'
	if path.String() != "m/44'/60'/0'/0/7" || copy != path {
		t.Fatal("caller mutation changed a validated path")
	}
}

func TestDerivationPathDecodeFailureClearsOldValue(t *testing.T) {
	for _, input := range []string{"null", "{}", "[]", "1", `"m/01"`, `"relative"`, `"m/0`, strings.Repeat(" ", walletmodel.MaxDerivationPathBytes*6+3)} {
		path, _ := walletmodel.ParseDerivationPath("m/0'")
		if err := path.UnmarshalJSON([]byte(input)); err == nil || path.Validate() == nil {
			t.Fatal("failed decode preserved an old valid path")
		}
	}
	path, _ := walletmodel.ParseDerivationPath("m/0'")
	if path.UnmarshalText([]byte("m/00")) == nil || path.Validate() == nil {
		t.Fatal("failed text decode preserved an old valid path")
	}
	var nilPath *walletmodel.DerivationPath
	if nilPath.UnmarshalText([]byte("m")) == nil || nilPath.UnmarshalJSON([]byte(`"m"`)) == nil {
		t.Fatal("nil decoder did not fail closed")
	}
}

func FuzzDerivationPath(f *testing.F) {
	for _, input := range []string{"m", "m/44'/60'/0'/0/0", "m/2147483647'", "m/0h", "m//1", "m/00", "m/0\x00", "m/4294967295"} {
		f.Add(input)
	}
	f.Fuzz(func(t *testing.T, input string) {
		path, err := walletmodel.ParseDerivationPath(input)
		if err != nil {
			if path != (walletmodel.DerivationPath{}) || err != domaincore.ErrInvalidArgument {
				t.Fatal("rejected path returned usable data or unstable error")
			}
			return
		}
		if path.Validate() != nil || path.String() != input || path.Depth() > walletmodel.MaxDerivationDepth {
			t.Fatal("accepted path is not bounded and canonical")
		}
		indices, err := path.Indices()
		if err != nil {
			t.Fatal("accepted path has no usable index sequence")
		}
		rebuilt, err := walletmodel.DerivationPathFromIndices(indices)
		if err != nil || rebuilt != path {
			t.Fatal("index round trip changed a path")
		}
	})
}
