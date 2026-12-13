package chain

import domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"

const MaxNamespaceBytes = 32
const MaxReferenceBytes = 128
const MaxProtocolIDBytes = 128
const MaxKeyPathBytes = 4096

// Ref identifies a chain independently of its transaction/consensus model.
// Reference is opaque and case-sensitive here; the selected profile applies
// its own numeric/encoding rules. This is an internal tuple, not a CAIP URI.
type Ref struct {
	Namespace string
	Reference string
}

func (r Ref) Validate() error {
	if len(r.Namespace) < 3 || len(r.Namespace) > MaxNamespaceBytes || r.Namespace[0] < 'a' || r.Namespace[0] > 'z' {
		return domaincore.ErrInvalidArgument
	}
	for i := range len(r.Namespace) {
		c := r.Namespace[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return domaincore.ErrInvalidArgument
		}
	}
	if len(r.Reference) == 0 || len(r.Reference) > MaxReferenceBytes {
		return domaincore.ErrInvalidArgument
	}
	for i := range len(r.Reference) {
		c := r.Reference[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return domaincore.ErrInvalidArgument
		}
	}
	return nil
}

type ProfileRef struct {
	ID           string
	RulesVersion uint32
}

func (r ProfileRef) Validate() error {
	if !ValidProtocolID(r.ID) || r.RulesVersion == 0 {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

type Selection struct {
	Chain   Ref
	Profile ProfileRef
}

func (s Selection) Validate() error {
	if s.Chain.Validate() != nil || s.Profile.Validate() != nil {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

// Stable protocol IDs are slash-separated lowercase alphanumeric segments.
// A segment may contain internal hyphens/dots. They are not paths or URLs.
func ValidProtocolID(s string) bool {
	if len(s) == 0 || len(s) > MaxProtocolIDBytes {
		return false
	}
	for i := range len(s) {
		c := s[i]
		alnum := c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
		if !alnum && c != '-' && c != '/' && c != '.' {
			return false
		}
		if !alnum && (i == 0 || i == len(s)-1) {
			return false
		}
		if c == '/' && (s[i-1] == '/' || s[i-1] == '-' || s[i-1] == '.') || (c == '-' || c == '.') && s[i-1] == '/' || c == '.' && s[i-1] == '.' {
			return false
		}
	}
	return true
}
