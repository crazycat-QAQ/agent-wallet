package wallet

import (
	"encoding/json"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"strconv"
	"strings"
)

const MaxDerivationDepth = 255

const HardenedDerivationBit = uint32(1 << 31)

const MaxDerivationIndex = HardenedDerivationBit - 1

const MaxDerivationPathBytes = 1 + MaxDerivationDepth*12

// DerivationPath is an immutable, canonical absolute BIP-32 path. Its zero
// value is invalid, not the root. Structural validity is NOT path authorization
// or EVM policy approval. No third-party path type crosses this boundary.
type DerivationPath struct{ canonical string }

// ParseDerivationPath accepts m or slash-separated decimal components under m,
// with a single ASCII apostrophe for hardening. Relative paths, whitespace, signs, h/H,
// leading zeros and indexes >= 2^31 before hardening are rejected, not repaired.
func ParseDerivationPath(input string) (DerivationPath, error) {
	if len(input) == 0 || len(input) > MaxDerivationPathBytes || input[0] != 'm' {
		return DerivationPath{}, domaincore.ErrInvalidArgument
	}
	if input == "m" {
		return DerivationPath{canonical: "m"}, nil
	}
	if len(input) < 3 || input[1] != '/' {
		return DerivationPath{}, domaincore.ErrInvalidArgument
	}
	components := strings.Split(input[2:], "/")
	if len(components) > MaxDerivationDepth {
		return DerivationPath{}, domaincore.ErrInvalidArgument
	}
	for _, component := range components {
		if strings.HasSuffix(component, "'") {
			component = component[:len(component)-1]
		}
		if len(component) == 0 || len(component) > 10 || len(component) > 1 && component[0] == '0' {
			return DerivationPath{}, domaincore.ErrInvalidArgument
		}
		var index uint64
		for i := range len(component) {
			if component[i] < '0' || component[i] > '9' {
				return DerivationPath{}, domaincore.ErrInvalidArgument
			}
			index = index*10 + uint64(component[i]-'0')
		}
		if index > uint64(MaxDerivationIndex) {
			return DerivationPath{}, domaincore.ErrInvalidArgument
		}
	}
	// Avoid retaining a potentially much larger caller request backing string.
	return DerivationPath{canonical: strings.Clone(input)}, nil
}

// DerivationPathFromIndices accepts BIP-32 encoded indices: bit 31 represents
// hardening. It copies no caller slice into the value. An explicit empty list
// constructs m; this differs from the invalid zero value.
func DerivationPathFromIndices(indices []uint32) (DerivationPath, error) {
	if len(indices) > MaxDerivationDepth {
		return DerivationPath{}, domaincore.ErrInvalidArgument
	}
	var text strings.Builder
	text.WriteByte('m')
	for _, index := range indices {
		text.WriteByte('/')
		text.WriteString(strconv.FormatUint(uint64(index&MaxDerivationIndex), 10))
		if index&HardenedDerivationBit != 0 {
			text.WriteByte('\'')
		}
	}
	return DerivationPath{canonical: text.String()}, nil
}

func (p DerivationPath) Validate() error {
	if p.canonical == "" {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

func (p DerivationPath) String() string { return p.canonical }

func (p DerivationPath) Depth() int { return strings.Count(p.canonical, "/") }

func (p DerivationPath) IsRoot() bool { return p.canonical == "m" }

// Indices returns independent BIP-32 indices. An invalid path fails rather than
// yielding the root's empty sequence. Only an explicit m returns nil, nil.
func (p DerivationPath) Indices() ([]uint32, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	if p.IsRoot() {
		return nil, nil
	}
	components := strings.Split(p.canonical[2:], "/")
	indices := make([]uint32, len(components))
	for i, component := range components {
		hardened := strings.HasSuffix(component, "'")
		if hardened {
			component = component[:len(component)-1]
		}
		index, _ := strconv.ParseUint(component, 10, 31) // Already validated.
		indices[i] = uint32(index)
		if hardened {
			indices[i] |= HardenedDerivationBit
		}
	}
	return indices, nil
}

func (p DerivationPath) MarshalText() ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return []byte(p.canonical), nil
}

func (p DerivationPath) MarshalJSON() ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(p.canonical)
}

func (p *DerivationPath) UnmarshalText(input []byte) error {
	if p == nil {
		return domaincore.ErrInvalidArgument
	}
	*p = DerivationPath{}
	if len(input) > MaxDerivationPathBytes {
		return domaincore.ErrInvalidArgument
	}
	parsed, err := ParseDerivationPath(string(input))
	if err != nil {
		return err
	}
	*p = parsed
	return nil
}

func (p *DerivationPath) UnmarshalJSON(input []byte) error {
	if p == nil {
		return domaincore.ErrInvalidArgument
	}
	*p = DerivationPath{}
	// An ASCII path can be represented using JSON Unicode escapes. Bound that
	// representation before allocating/decoding, then apply the same parser.
	if len(input) > MaxDerivationPathBytes*6+2 {
		return domaincore.ErrInvalidArgument
	}
	var text string
	if err := json.Unmarshal(input, &text); err != nil {
		return domaincore.ErrInvalidArgument
	}
	parsed, err := ParseDerivationPath(text)
	if err != nil {
		return err
	}
	*p = parsed
	return nil
}
