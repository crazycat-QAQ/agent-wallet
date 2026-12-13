package policy

import domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"

// Head is a trusted snapshot supplied by the consuming use case, never a
// client-provided rollback checkpoint. Even an empty history needs its scope.
// A failed/missing repository read must not be turned into an empty Head.
type Head struct {
	Scope   Scope
	Version domaincore.StateVersion
	Hash    ManifestHash
}

func (h Head) Validate() error {
	if h.Scope.Validate() != nil || uint64(h.Version) > domaincore.MaxVersion || (h.Version == 0) != (h.Hash == (ManifestHash{})) {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

type Transition string

const Genesis Transition = "genesis"
const Advance Transition = "advance"
const Unchanged Transition = "unchanged"

// CheckVersion checks structural continuity, not the signature or storage CAS.
// Unchanged means exact content retry, never permission to repeat side effects.
func CheckVersion(current Head, candidate Manifest, hash ManifestHash) (Transition, error) {
	if current.Validate() != nil || candidate.Validate() != nil || hash == (ManifestHash{}) {
		return "", domaincore.ErrInvalidArgument
	}
	f := candidate.fields
	if current.Scope != f.Scope {
		return "", domaincore.ErrScopeMismatch
	}
	if current.Version == f.PolicyVersion {
		if current.Hash == hash {
			return Unchanged, nil
		}
		return "", domaincore.ErrVersionConflict
	}
	if uint64(current.Version) >= domaincore.MaxVersion || f.PolicyVersion != current.Version+1 || f.PreviousPolicyHash != current.Hash || hash == current.Hash {
		return "", domaincore.ErrVersionConflict
	}
	if current.Version == 0 {
		return Genesis, nil
	}
	return Advance, nil
}
