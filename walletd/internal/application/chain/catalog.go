package chain

import (
	"context"
	"reflect"

	domainchain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	chainports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/chain"
)

type entry struct {
	descriptor domainchain.Descriptor
	profile    chainports.Profile
}

// Catalog is an immutable catalog of trusted input-validation profiles. It is
// not a list of authorized/configured networks or enabled transaction backends.
type Catalog struct {
	profiles map[domainchain.ProfileRef]entry
}

func NewCatalog(profiles ...chainports.Profile) (catalog *Catalog, err error) {
	// Normalize malformed trusted DI, including typed nil and Descriptor panic.
	defer func() {
		if recover() != nil {
			catalog = nil
			err = domaincore.ErrInvalidArgument
		}
	}()
	if len(profiles) == 0 {
		return nil, domaincore.ErrInvalidArgument
	}
	entries := make(map[domainchain.ProfileRef]entry, len(profiles))
	for _, profile := range profiles {
		if nilProfile(profile) {
			return nil, domaincore.ErrInvalidArgument
		}
		descriptor := profile.Descriptor()
		if descriptor.Validate() != nil {
			return nil, domaincore.ErrInvalidArgument
		}
		if _, exists := entries[descriptor.Ref]; exists {
			return nil, domaincore.ErrAlreadyExists
		}
		entries[descriptor.Ref] = entry{descriptor: descriptor, profile: profile}
	}
	return &Catalog{profiles: entries}, nil
}

func (c *Catalog) Resolve(ctx context.Context, selection domainchain.Selection) (profile chainports.Profile, err error) {
	defer func() {
		if recover() != nil {
			profile = nil
			err = domaincore.ErrInvalidArgument
		}
	}()
	if ctx == nil {
		return nil, domaincore.ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c == nil || selection.Validate() != nil {
		return nil, domaincore.ErrInvalidArgument
	}
	selected, ok := c.profiles[selection.Profile]
	if !ok || selected.descriptor.Namespace != selection.Chain.Namespace {
		return nil, domaincore.ErrNotFound
	}
	if selected.profile.Descriptor() != selected.descriptor {
		return nil, domaincore.ErrVersionConflict
	}
	validationErr := selected.profile.ValidateChain(ctx, selection.Chain)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Only the context itself supplies cancellation. A provider's arbitrary
	// errors/strings never escape this lookup or appear in API/log diagnostics.
	if validationErr != nil {
		return nil, domaincore.ErrInvalidArgument
	}
	if selected.profile.Descriptor() != selected.descriptor {
		return nil, domaincore.ErrVersionConflict
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return selected.profile, nil
}

func nilProfile(profile chainports.Profile) bool {
	if profile == nil {
		return true
	}
	v := reflect.ValueOf(profile)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	}
	return false
}

var _ chainports.ProfileResolver = (*Catalog)(nil)
