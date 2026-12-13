package chain_test

import (
	"context"
	"errors"
	"sync"
	"testing"

	evmadapter "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/chain/evm"
	chainapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/chain"
	domainchain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	domainevm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	chainports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/chain"
)

// Test-only second namespace, not a production chain/backend or tx adapter.
type profileStub struct {
	descriptor domainchain.Descriptor
	validate   func(context.Context, domainchain.Ref) error
}

func (p *profileStub) Descriptor() domainchain.Descriptor { return p.descriptor }
func (p *profileStub) ValidateChain(ctx context.Context, ref domainchain.Ref) error {
	if p.validate != nil {
		return p.validate(ctx, ref)
	}
	if ref.Namespace != p.descriptor.Namespace || ref.Validate() != nil {
		return domaincore.ErrInvalidArgument
	}
	return nil
}
func (p *profileStub) CheckKeyCompatibility(context.Context, domainchain.KeyCapabilities, domainchain.DerivationRequest) error {
	return domaincore.ErrInvalidArgument
}

func otherProfile() *profileStub {
	return &profileStub{descriptor: domainchain.Descriptor{
		Ref: domainchain.ProfileRef{ID: "test/other/v1", RulesVersion: 1}, Namespace: "example",
		Signing: domainchain.SigningProfile{Algorithm: "test/v1", Curve: "test/curve", PublicKeyEncoding: "test/public", SignatureEncoding: "test/signature", MessageEncoding: "test/message"}, DerivationScheme: "none",
	}}
}
func selection() domainchain.Selection {
	return domainchain.Selection{Chain: domainchain.Ref{Namespace: domainevm.Namespace, Reference: "1"}, Profile: domainevm.Descriptor().Ref}
}

func TestCatalogExplicitSelectionNoNamespaceVersionFallback(t *testing.T) {
	other := otherProfile()
	profiles := []chainports.Profile{evmadapter.Validator{}, other}
	catalog, err := chainapp.NewCatalog(profiles...)
	if err != nil {
		t.Fatal(err)
	}
	profiles[0] = nil // constructor must own the registration list.
	if profile, err := catalog.Resolve(context.Background(), selection()); err != nil || profile.Descriptor() != domainevm.Descriptor() {
		t.Fatal("EVM lookup failed", err)
	}
	nonNumeric := domainchain.Selection{Chain: domainchain.Ref{Namespace: "example", Reference: "Genesis_A"}, Profile: other.descriptor.Ref}
	if profile, err := catalog.Resolve(context.Background(), nonNumeric); err != nil || profile != other {
		t.Fatal("public catalog imposed numeric chain ID", err)
	}
	for index, mutate := range []func(*domainchain.Selection){
		func(s *domainchain.Selection) { s.Chain.Namespace = "example" },
		func(s *domainchain.Selection) { s.Profile.ID = "test/unregistered/v1" },
		func(s *domainchain.Selection) { s.Profile.RulesVersion++ },
	} {
		bad := selection()
		mutate(&bad)
		if profile, err := catalog.Resolve(context.Background(), bad); err != domaincore.ErrNotFound || profile != nil {
			t.Fatal("unknown selection fell back", index, err)
		}
	}
	for _, reference := range []string{"0", "01", "Genesis_A", "-1"} {
		bad := selection()
		bad.Chain.Reference = reference
		if p, err := catalog.Resolve(context.Background(), bad); err != domaincore.ErrInvalidArgument || p != nil {
			t.Fatal("provider chain validation skipped")
		}
	}
	bad := selection()
	bad.Profile.RulesVersion = 0
	if p, err := catalog.Resolve(context.Background(), bad); err != domaincore.ErrInvalidArgument || p != nil {
		t.Fatal("invalid selection shape")
	}
}

func TestCatalogRejectsInvalidDIAndDuplicateImplementationVersion(t *testing.T) {
	var typedNil *profileStub
	for _, profiles := range [][]chainports.Profile{nil, {nil}, {typedNil}, {&profileStub{}}, {&panicDescriptor{}}} {
		if c, err := chainapp.NewCatalog(profiles...); err != domaincore.ErrInvalidArgument || c != nil {
			t.Fatal("invalid DI accepted")
		}
	}
	if c, err := chainapp.NewCatalog(evmadapter.Validator{}, evmadapter.Validator{}); err != domaincore.ErrAlreadyExists || c != nil {
		t.Fatal("duplicate profile overwritten")
	}
	one, two := otherProfile(), otherProfile()
	two.descriptor.Namespace = "another"
	if c, err := chainapp.NewCatalog(one, two); err != domaincore.ErrAlreadyExists || c != nil {
		t.Fatal("same implementation/version reassigned across namespace")
	}
	two.descriptor.Ref.RulesVersion++
	if _, err := chainapp.NewCatalog(one, two); err != nil {
		t.Fatal("explicit different version could not coexist")
	}
}

type panicDescriptor struct{ profileStub }

func (*panicDescriptor) Descriptor() domainchain.Descriptor { panic("sensitive-provider-detail") }

func TestCatalogDescriptorDriftErrorsPanicAndCancellationReturnNoProfile(t *testing.T) {
	for _, duringValidation := range []bool{false, true} {
		stub := otherProfile()
		selected := domainchain.Selection{Chain: domainchain.Ref{Namespace: "example", Reference: "1"}, Profile: stub.descriptor.Ref}
		catalog, _ := chainapp.NewCatalog(stub)
		if duringValidation {
			stub.validate = func(context.Context, domainchain.Ref) error { stub.descriptor.Signing.Curve = "changed"; return nil }
		} else {
			stub.descriptor.Signing.Curve = "changed"
		}
		if p, err := catalog.Resolve(context.Background(), selected); p != nil || err != domaincore.ErrVersionConflict {
			t.Fatal("mutable descriptor accepted", err)
		}
	}
	for _, behavior := range []func(context.Context, domainchain.Ref) error{
		func(context.Context, domainchain.Ref) error { return errors.New("sensitive-provider-detail") },
		func(context.Context, domainchain.Ref) error { panic("sensitive-provider-detail") },
	} {
		stub := otherProfile()
		stub.validate = behavior
		catalog, _ := chainapp.NewCatalog(stub)
		selected := domainchain.Selection{Chain: domainchain.Ref{Namespace: "example", Reference: "1"}, Profile: stub.descriptor.Ref}
		if p, err := catalog.Resolve(context.Background(), selected); p != nil || err != domaincore.ErrInvalidArgument {
			t.Fatal("provider error/panic leaked")
		}
	}
	stub := otherProfile()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stub.validate = func(context.Context, domainchain.Ref) error { cancel(); return nil }
	catalog, _ := chainapp.NewCatalog(stub)
	selected := domainchain.Selection{Chain: domainchain.Ref{Namespace: "example", Reference: "1"}, Profile: stub.descriptor.Ref}
	if p, err := catalog.Resolve(ctx, selected); p != nil || err != context.Canceled {
		t.Fatal("post-validation cancellation lost")
	}
	if p, err := catalog.Resolve(nil, selected); p != nil || err != domaincore.ErrInvalidArgument {
		t.Fatal("nil context accepted")
	}
	var missing *chainapp.Catalog
	if p, err := missing.Resolve(context.Background(), selected); p != nil || err != domaincore.ErrInvalidArgument {
		t.Fatal("nil catalog accepted")
	}
}

func TestCatalogConcurrentImmutableReads(t *testing.T) {
	catalog, _ := chainapp.NewCatalog(evmadapter.Validator{})
	var wait sync.WaitGroup
	for range 32 {
		wait.Go(func() {
			for range 100 {
				if p, err := catalog.Resolve(context.Background(), selection()); err != nil || p == nil {
					t.Error("concurrent selection failed")
				}
			}
		})
	}
	wait.Wait()
}

type publicationCancelProfile struct {
	profileStub
	calls  int
	cancel context.CancelFunc
}

func (p *publicationCancelProfile) Descriptor() domainchain.Descriptor {
	p.calls++
	if p.calls == 3 {
		p.cancel()
	} // Constructor, pre-validation, then final publication read.
	return p.descriptor
}
func TestCatalogCancellationDuringFinalDescriptorDoesNotPublishProfile(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p := &publicationCancelProfile{profileStub: *otherProfile(), cancel: cancel}
	c, e := chainapp.NewCatalog(p)
	if e != nil {
		t.Fatal(e)
	}
	selected := domainchain.Selection{Chain: domainchain.Ref{Namespace: p.descriptor.Namespace, Reference: "Genesis_A"}, Profile: p.descriptor.Ref}
	profile, e := c.Resolve(ctx, selected)
	if profile != nil || e != context.Canceled {
		t.Fatal("final descriptor cancellation published a profile", e)
	}
}

func FuzzChainProfileSelection(f *testing.F) {
	f.Add("eip155", "1", domainevm.ProfileID, uint32(1))
	f.Add("example", "Genesis_A", "test/other/v1", uint32(1))
	f.Add("eip155", "01", domainevm.ProfileID, uint32(1))
	other := otherProfile()
	catalog, _ := chainapp.NewCatalog(evmadapter.Validator{}, other)
	f.Fuzz(func(t *testing.T, namespace, reference, id string, version uint32) {
		selection := domainchain.Selection{Chain: domainchain.Ref{Namespace: namespace, Reference: reference}, Profile: domainchain.ProfileRef{ID: id, RulesVersion: version}}
		profile, err := catalog.Resolve(context.Background(), selection)
		if err != nil {
			if profile != nil {
				t.Fatal("partial profile")
			}
			return
		}
		if selection.Validate() != nil || profile == nil || profile.Descriptor().Ref != selection.Profile || profile.Descriptor().Namespace != namespace {
			t.Fatal("route mismatch")
		}
		if profile == other {
			if namespace != "example" || id != "test/other/v1" || version != 1 {
				t.Fatal("test namespace fallback")
			}
			return
		}
		if namespace != domainevm.Namespace || id != domainevm.ProfileID || version != domainevm.RulesVersion || domainevm.ValidateChain(selection.Chain) != nil {
			t.Fatal("EVM fallback")
		}
	})
}
