package storage_test

import (
	"errors"
	"fmt"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	storagemodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	"strings"
	"testing"
	"time"
)

var epoch = time.Date(2026, 9, 9, 0, 0, 0, 0, time.UTC)

func version() domaincore.RecordVersion {
	return domaincore.RecordVersion{Version: 1, CreatedAt: epoch, UpdatedAt: epoch}
}

func advance(v domaincore.RecordVersion) domaincore.RecordVersion {
	v.Version++
	v.UpdatedAt = v.UpdatedAt.Add(time.Second)
	return v
}

func instance() storagemodel.InstanceMetadata {
	return storagemodel.InstanceMetadata{
		ID: "instance-1", NodeRole: domaincore.RoleLocal, Environment: "test",
		State: domaincore.InstanceInitialized, OwnerPublicKeyVersion: 1, RecordVersion: version(),
	}
}

func wallet() storagemodel.WalletMetadata {
	return storagemodel.WalletMetadata{
		Ref:  domaincore.WalletRef{InstanceID: "instance-1", WalletID: "wallet-1"},
		Mode: domaincore.WalletMPC2of2, State: domaincore.WalletCreatePending, RecordVersion: version(),
	}
}

func operation() storagemodel.OperationRecord {
	return storagemodel.OperationRecord{
		Ref:  domaincore.OperationRef{Scope: domaincore.OperationScope{InstanceID: "instance-1"}, OperationID: "op-1"},
		Kind: domaincore.OperationWalletCreate, State: domaincore.OperationPending, RecordVersion: version(),
	}
}

func idempotency() storagemodel.IdempotencyRecord {
	return storagemodel.IdempotencyRecord{
		Ref: storagemodel.IdempotencyRef{
			Scope:    domaincore.OperationScope{InstanceID: "instance-1"},
			CallerID: "owner-1", Kind: domaincore.OperationWalletCreate, Key: "request-1",
		},
		BodyHash: [32]byte{1}, OperationID: "op-1", CreatedAt: epoch,
	}
}

func wantError(t *testing.T, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestInstanceInitializationAndImmutability(t *testing.T) {
	initial := instance()
	initial.State, initial.OwnerPublicKeyVersion = domaincore.InstanceUninitialized, 0
	wantError(t, initial.ValidateCreate(), nil)
	ready := initial
	ready.State, ready.OwnerPublicKeyVersion = domaincore.InstanceInitialized, 1
	ready.RecordVersion = advance(initial.RecordVersion)
	wantError(t, initial.ValidateUpdate(1, ready), nil)
	wantError(t, ready.ValidateCreate(), domaincore.ErrInvalidTransition)

	for _, test := range []struct {
		name string
		edit func(*storagemodel.InstanceMetadata)
		want error
	}{
		{"instance", func(v *storagemodel.InstanceMetadata) { v.ID = "instance-2" }, domaincore.ErrImmutableField},
		{"role", func(v *storagemodel.InstanceMetadata) { v.NodeRole = domaincore.RolePolicy }, domaincore.ErrImmutableField},
		{"environment", func(v *storagemodel.InstanceMetadata) { v.Environment = "prod" }, domaincore.ErrImmutableField},
		{"reinitialize", func(v *storagemodel.InstanceMetadata) { v.State = domaincore.InstanceUninitialized }, domaincore.ErrInvalidTransition},
		{"runtime state", func(v *storagemodel.InstanceMetadata) { v.State = "READY" }, domaincore.ErrInvalidArgument},
		{"owner missing", func(v *storagemodel.InstanceMetadata) { v.OwnerPublicKeyVersion = 0 }, domaincore.ErrInvalidArgument},
	} {
		t.Run(test.name, func(t *testing.T) {
			next := ready
			next.RecordVersion = advance(ready.RecordVersion)
			test.edit(&next)
			wantError(t, ready.ValidateUpdate(ready.Version, next), test.want)
		})
	}
	ready.OwnerPublicKeyVersion = 3
	next := ready
	next.RecordVersion = advance(ready.RecordVersion)
	next.OwnerPublicKeyVersion = 2
	wantError(t, ready.ValidateUpdate(ready.Version, next), domaincore.ErrInvalidTransition)
}

func TestVersionedUpdates(t *testing.T) {
	current := version()
	current.Version = 5
	current.UpdatedAt = epoch.Add(time.Minute)
	for _, test := range []struct {
		name     string
		expected domaincore.StateVersion
		edit     func(*domaincore.RecordVersion)
		want     error
	}{
		{"advance", 5, func(*domaincore.RecordVersion) {}, nil},
		{"stale writer", 4, func(*domaincore.RecordVersion) {}, domaincore.ErrVersionConflict},
		{"zero expected", 0, func(*domaincore.RecordVersion) {}, domaincore.ErrInvalidArgument},
		{"overflow expected", ^domaincore.StateVersion(0), func(*domaincore.RecordVersion) {}, domaincore.ErrInvalidArgument},
		{"skip version", 5, func(v *domaincore.RecordVersion) { v.Version = 7 }, domaincore.ErrVersionConflict},
		{"reuse version", 5, func(v *domaincore.RecordVersion) { v.Version = 5 }, domaincore.ErrVersionConflict},
		{"change creation", 5, func(v *domaincore.RecordVersion) { v.CreatedAt = epoch.Add(time.Second) }, domaincore.ErrImmutableField},
		{"time goes backwards", 5, func(v *domaincore.RecordVersion) { v.UpdatedAt = epoch.Add(time.Second) }, domaincore.ErrInvalidArgument},
		{"time before creation", 5, func(v *domaincore.RecordVersion) { v.UpdatedAt = epoch.Add(-time.Second) }, domaincore.ErrInvalidArgument},
		{"missing time", 5, func(v *domaincore.RecordVersion) { v.UpdatedAt = time.Time{} }, domaincore.ErrInvalidArgument},
		{"non UTC", 5, func(v *domaincore.RecordVersion) { v.UpdatedAt = v.UpdatedAt.In(time.FixedZone("east", 3600)) }, domaincore.ErrInvalidArgument},
	} {
		t.Run(test.name, func(t *testing.T) {
			next := advance(current)
			test.edit(&next)
			wantError(t, current.ValidateUpdate(test.expected, next), test.want)
		})
	}
	wantError(t, (domaincore.RecordVersion{}).Validate(), domaincore.ErrInvalidArgument)
	wantError(t, advance(version()).ValidateCreate(), domaincore.ErrInvalidArgument)
	lateCreation := version()
	lateCreation.UpdatedAt = epoch.Add(time.Second)
	wantError(t, lateCreation.ValidateCreate(), domaincore.ErrInvalidArgument)
	last := current
	last.Version = ^domaincore.StateVersion(0)
	next := advance(last)
	wantError(t, last.ValidateUpdate(last.Version, next), domaincore.ErrInvalidArgument)
}

func TestWalletLifecycleOrdering(t *testing.T) {
	current := wallet()
	wantError(t, current.ValidateCreate(), nil)
	for _, state := range []domaincore.WalletState{
		domaincore.WalletMaterialStaged, domaincore.WalletBackupReady, domaincore.WalletCommitting,
		domaincore.WalletActive, domaincore.WalletLocked, domaincore.WalletActive, domaincore.WalletArchived,
	} {
		next := current
		next.State, next.RecordVersion = state, advance(current.RecordVersion)
		wantError(t, current.ValidateUpdate(current.Version, next), nil)
		current = next
	}

	for _, test := range []struct{ from, to domaincore.WalletState }{
		{domaincore.WalletCreatePending, domaincore.WalletActive},
		{domaincore.WalletMaterialStaged, domaincore.WalletCommitting},
		{domaincore.WalletCommitting, domaincore.WalletAborting},
		{domaincore.WalletCommitUnknown, domaincore.WalletActive},
		{domaincore.WalletCreateRecoveryRequired, domaincore.WalletCreatePending},
		{domaincore.WalletCreateRecoveryRequired, domaincore.WalletActive},
		{domaincore.WalletRecoveryLocked, domaincore.WalletActive},
		{domaincore.WalletRefreshCommitting, domaincore.WalletActive},
		{domaincore.WalletArchived, domaincore.WalletActive},
		{domaincore.WalletArchived, domaincore.WalletArchived},
		{domaincore.WalletAborted, domaincore.WalletAborted},
		{"unexpected", "unexpected"},
	} {
		t.Run(string(test.from)+" to "+string(test.to), func(t *testing.T) {
			if test.from.CanTransitionTo(test.to) {
				t.Fatal("unsafe wallet transition accepted")
			}
		})
	}
	for _, path := range [][]domaincore.WalletState{
		{domaincore.WalletCreatePending, domaincore.WalletAborting, domaincore.WalletAborted},
		{domaincore.WalletCommitting, domaincore.WalletCommitUnknown, domaincore.WalletCreateRecoveryRequired},
	} {
		for i := 1; i < len(path); i++ {
			if !path[i-1].CanTransitionTo(path[i]) {
				t.Fatalf("safe path rejected: %s to %s", path[i-1], path[i])
			}
		}
	}
	wantError(t, current.ValidateCreate(), domaincore.ErrInvalidTransition)
	next := current
	next.RecordVersion = advance(current.RecordVersion)
	wantError(t, current.ValidateUpdate(current.Version, next), domaincore.ErrInvalidTransition)
}

func TestWalletScopeRoleAndImmutableFields(t *testing.T) {
	w := wallet()
	i := instance()
	wantError(t, w.ValidateForInstance(i), nil)
	i.NodeRole = domaincore.RolePolicy
	wantError(t, w.ValidateForInstance(i), nil)
	w.Mode = domaincore.WalletLocalHD
	wantError(t, w.ValidateForInstance(i), domaincore.ErrInvalidArgument)
	i.NodeRole = domaincore.RoleLocal
	wantError(t, w.ValidateForInstance(i), nil)
	w.State = domaincore.WalletRefreshCommitting
	wantError(t, w.Validate(), domaincore.ErrInvalidArgument)
	w = wallet()
	i.ID = "instance-2"
	wantError(t, w.ValidateForInstance(i), domaincore.ErrScopeMismatch)
	i = instance()
	i.State = domaincore.InstanceUninitialized
	wantError(t, w.ValidateForInstance(i), domaincore.ErrInvalidTransition)
	for _, edit := range []func(*storagemodel.WalletMetadata){
		func(v *storagemodel.WalletMetadata) { v.Ref.InstanceID = "instance-2" },
		func(v *storagemodel.WalletMetadata) { v.Ref.WalletID = "wallet-2" },
		func(v *storagemodel.WalletMetadata) { v.Mode = domaincore.WalletLocalHD },
	} {
		next := w
		next.RecordVersion = advance(w.RecordVersion)
		edit(&next)
		wantError(t, w.ValidateUpdate(w.Version, next), domaincore.ErrImmutableField)
	}
}

func TestOperationRecoveryAndTerminalResults(t *testing.T) {
	pending := operation()
	wantError(t, pending.ValidateCreate(), nil)
	running := pending
	running.State, running.RecordVersion = domaincore.OperationRunning, advance(pending.RecordVersion)
	wantError(t, pending.ValidateUpdate(pending.Version, running), nil)
	unknown := running
	unknown.State, unknown.ErrorCode = domaincore.OperationRecoveryRequired, domaincore.ErrCommitUnknown
	unknown.RecordVersion = advance(running.RecordVersion)
	wantError(t, running.ValidateUpdate(running.Version, unknown), nil)
	success := unknown
	success.State, success.ErrorCode, success.Result = domaincore.OperationSucceeded, "", []byte(`{"walletId":"wallet-1"}`)
	success.RecordVersion = advance(unknown.RecordVersion)
	wantError(t, unknown.ValidateUpdate(unknown.Version, success), nil)
	changed := success
	changed.Result, changed.RecordVersion = []byte(`{"walletId":"wallet-2"}`), advance(success.RecordVersion)
	wantError(t, success.ValidateUpdate(success.Version, changed), domaincore.ErrInvalidTransition)
	if unknown.State.CanTransitionTo(domaincore.OperationRunning) {
		t.Fatal("unknown outcome must not restart the operation")
	}
	failed := running
	failed.State, failed.ErrorCode, failed.RecordVersion = domaincore.OperationFailed, domaincore.ErrInvalidArgument, advance(running.RecordVersion)
	wantError(t, running.ValidateUpdate(running.Version, failed), nil)
	changed = failed
	changed.ErrorCode, changed.RecordVersion = domaincore.ErrNotFound, advance(failed.RecordVersion)
	wantError(t, failed.ValidateUpdate(failed.Version, changed), domaincore.ErrInvalidTransition)
	wantError(t, success.ValidateCreate(), domaincore.ErrInvalidTransition)

	for _, test := range []struct {
		name string
		edit func(*storagemodel.OperationRecord)
	}{
		{"premature result", func(v *storagemodel.OperationRecord) { v.Result = []byte("result") }},
		{"premature error", func(v *storagemodel.OperationRecord) { v.ErrorCode = domaincore.ErrStorageFailure }},
		{"empty success", func(v *storagemodel.OperationRecord) { v.State = domaincore.OperationSucceeded }},
		{"failure without code", func(v *storagemodel.OperationRecord) { v.State = domaincore.OperationFailed }},
		{"unknown treated as failure", func(v *storagemodel.OperationRecord) {
			v.State, v.ErrorCode = domaincore.OperationFailed, domaincore.ErrCommitUnknown
		}},
		{"error includes input", func(v *storagemodel.OperationRecord) {
			v.State, v.ErrorCode = domaincore.OperationFailed, "SECRET-CANARY"
		}},
		{"oversized result", func(v *storagemodel.OperationRecord) {
			v.State, v.Result = domaincore.OperationSucceeded, make([]byte, domaincore.MaxOperationResultBytes+1)
		}},
		{"future kind", func(v *storagemodel.OperationRecord) { v.Kind = "SIGN" }},
		{"wrong scope", func(v *storagemodel.OperationRecord) { v.Ref.Scope.WalletID = "wallet-1" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := operation()
			test.edit(&r)
			wantError(t, r.Validate(), domaincore.ErrInvalidArgument)
		})
	}
	for _, edit := range []func(*storagemodel.OperationRecord){
		func(v *storagemodel.OperationRecord) { v.Ref.OperationID = "op-2" },
		func(v *storagemodel.OperationRecord) { v.Ref.Scope.InstanceID = "instance-2" },
		func(v *storagemodel.OperationRecord) { v.Kind = domaincore.OperationInstanceInit },
	} {
		next := running
		next.RecordVersion = advance(running.RecordVersion)
		edit(&next)
		wantError(t, running.ValidateUpdate(running.Version, next), domaincore.ErrImmutableField)
	}
}

func TestIdempotencyReplayAndAssociation(t *testing.T) {
	original := idempotency()
	wantError(t, original.Validate(), nil)
	wantError(t, original.ValidateOperation(operation()), nil)
	retry := original
	retry.OperationID, retry.CreatedAt = "op-2", epoch.Add(time.Minute)
	wantError(t, original.ValidateReplay(retry), nil)
	if original.OperationID != "op-1" {
		t.Fatal("validation mutated original operation association")
	}
	retry.BodyHash[0] = 2
	wantError(t, original.ValidateReplay(retry), domaincore.ErrIdempotencyConflict)
	for _, edit := range []func(*storagemodel.IdempotencyRecord){
		func(v *storagemodel.IdempotencyRecord) { v.Ref.Scope.InstanceID = "instance-2" },
		func(v *storagemodel.IdempotencyRecord) { v.Ref.CallerID = "owner-2" },
		func(v *storagemodel.IdempotencyRecord) { v.Ref.Kind = domaincore.OperationInstanceInit },
		func(v *storagemodel.IdempotencyRecord) { v.Ref.Key = "request-2" },
	} {
		retry = original
		edit(&retry)
		wantError(t, original.ValidateReplay(retry), domaincore.ErrScopeMismatch)
	}
	for _, edit := range []func(*storagemodel.OperationRecord){
		func(v *storagemodel.OperationRecord) { v.Ref.Scope.InstanceID = "instance-2" },
		func(v *storagemodel.OperationRecord) { v.Ref.OperationID = "op-2" },
		func(v *storagemodel.OperationRecord) { v.Kind = domaincore.OperationInstanceInit },
	} {
		op := operation()
		edit(&op)
		wantError(t, original.ValidateOperation(op), domaincore.ErrScopeMismatch)
	}
	for _, edit := range []func(*storagemodel.IdempotencyRecord){
		func(v *storagemodel.IdempotencyRecord) { v.BodyHash = [32]byte{} },
		func(v *storagemodel.IdempotencyRecord) { v.OperationID = "" },
		func(v *storagemodel.IdempotencyRecord) { v.CreatedAt = time.Time{} },
		func(v *storagemodel.IdempotencyRecord) { v.Ref.CallerID = "" },
		func(v *storagemodel.IdempotencyRecord) { v.Ref.Key = "" },
		func(v *storagemodel.IdempotencyRecord) {
			v.Ref.Key = strings.Repeat("a", domaincore.MaxIdempotencyKeyBytes+1)
		},
		func(v *storagemodel.IdempotencyRecord) { v.Ref.Scope.WalletID = "wallet-1" },
	} {
		bad := original
		edit(&bad)
		wantError(t, bad.Validate(), domaincore.ErrInvalidArgument)
	}
}

func TestIdentifiersScopesAndQueries(t *testing.T) {
	for _, value := range []string{"a", "instance-1", "A_b.c:1", strings.Repeat("a", domaincore.MaxIdentifierBytes)} {
		if !domaincore.InstanceID(value).Valid() || !domaincore.WalletID(value).Valid() || !domaincore.OperationID(value).Valid() {
			t.Errorf("valid ID rejected: %q", value)
		}
	}
	for _, value := range []string{"", " ", " a", "a ", "../a", "/tmp/a", "a/b", "a\\b", "a\n", "a\x00", "钱包", string([]byte{0xff}), strings.Repeat("a", domaincore.MaxIdentifierBytes+1)} {
		if domaincore.InstanceID(value).Valid() || domaincore.WalletID(value).Valid() || domaincore.OperationID(value).Valid() {
			t.Errorf("invalid ID accepted: %q", value)
		}
	}
	wantError(t, (domaincore.OperationScope{InstanceID: "instance-1"}).Validate(), nil)
	wantError(t, (domaincore.OperationScope{InstanceID: "instance-1", WalletID: "wallet-1"}).Validate(), nil)
	wantError(t, (domaincore.OperationScope{InstanceID: "instance-1", WalletID: " "}).Validate(), domaincore.ErrInvalidArgument)
	wantError(t, (domaincore.WalletRef{InstanceID: "instance-1"}).Validate(), domaincore.ErrInvalidArgument)
	wantError(t, (domaincore.OperationRef{Scope: domaincore.OperationScope{InstanceID: "instance-1"}}).Validate(), domaincore.ErrInvalidArgument)
	for _, limit := range []uint32{1, 100} {
		wantError(t, (storagemodel.PageRequest{Limit: limit}).Validate(), nil)
	}
	for _, page := range []storagemodel.PageRequest{{}, {Limit: 101}, {Limit: 1, AfterID: "../cursor"}} {
		wantError(t, page.Validate(), domaincore.ErrInvalidArgument)
	}
	q := storagemodel.WalletQuery{InstanceID: "instance-1", Page: storagemodel.PageRequest{AfterID: "wallet-1", Limit: 10}}
	wantError(t, q.Validate(), nil)
	q.InstanceID = ""
	wantError(t, q.Validate(), domaincore.ErrInvalidArgument)
	wantError(t, (storagemodel.OperationQuery{Scope: operation().Ref.Scope, Page: storagemodel.PageRequest{Limit: 10}}).Validate(), nil)
	wantError(t, (storagemodel.OperationQuery{}).Validate(), domaincore.ErrInvalidArgument)
}

func TestErrorCategoriesAndInputRedaction(t *testing.T) {
	if errors.Is(domaincore.ErrCommitUnknown, domaincore.ErrStorageFailure) || errors.Is(domaincore.ErrIdempotencyConflict, domaincore.ErrVersionConflict) {
		t.Fatal("distinct outcomes collapsed into the same category")
	}
	wrapped := fmt.Errorf("storage operation: %w", domaincore.ErrCommitUnknown)
	wantError(t, wrapped, domaincore.ErrCommitUnknown)
	if domaincore.ErrorCode("SECRET-CANARY").Error() != "UNKNOWN_ERROR" {
		t.Fatal("unknown error code exposed raw input")
	}
	i := instance()
	i.Environment = "SECRET-CANARY\n"
	err := i.Validate()
	wantError(t, err, domaincore.ErrInvalidArgument)
	if strings.Contains(err.Error(), "CANARY") {
		t.Fatal("validation error echoed rejected input")
	}
	if domaincore.InstanceState("SEALED").Valid() || domaincore.WalletMode("future").Valid() || domaincore.OperationState("future").Valid() {
		t.Fatal("unknown enum accepted")
	}
	if domaincore.WalletMPC2of2.ValidForRole("future") {
		t.Fatal("unknown role accepted")
	}
}

func FuzzStorageValidationDoesNotEchoInput(f *testing.F) {
	for _, seed := range []string{"instance-1", "", "../SECRET-CANARY", "bad\x00input", "钱包"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, input string) {
		i := instance()
		i.ID = domaincore.InstanceID(input)
		err := i.Validate()
		if err != nil && err != domaincore.ErrInvalidArgument {
			t.Fatalf("unexpected validation error: %v", err)
		}
		if err == nil && !i.ID.Valid() {
			t.Fatal("record accepted an invalid identity")
		}
	})
}

func TestPortableVersionAndTimeBounds(t *testing.T) {
	r := version()
	r.Version = domaincore.StateVersion(domaincore.MaxVersion - 1)
	next := advance(r)
	wantError(t, r.ValidateUpdate(r.Version, next), nil)
	wantError(t, next.ValidateUpdate(next.Version, advance(next)), domaincore.ErrInvalidArgument)
	i := instance()
	i.OwnerPublicKeyVersion = domaincore.MaxVersion
	wantError(t, i.Validate(), nil)
	i.OwnerPublicKeyVersion++
	wantError(t, i.Validate(), domaincore.ErrInvalidArgument)
	for _, year := range []int{0, 10000} {
		r := version()
		r.CreatedAt = time.Date(year, 1, 1, 0, 0, 0, 0, time.UTC)
		r.UpdatedAt = r.CreatedAt
		wantError(t, r.Validate(), domaincore.ErrInvalidArgument)
	}
}
