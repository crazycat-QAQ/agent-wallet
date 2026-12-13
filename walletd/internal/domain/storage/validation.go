package storage

import (
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
)

func (r InstanceMetadata) Validate() error {
	if !r.ID.Valid() || !r.NodeRole.IsInstanceRole() || !domaincore.ValidToken(r.Environment, domaincore.MaxEnvironmentBytes) || !r.State.Valid() || r.OwnerPublicKeyVersion > domaincore.MaxVersion {
		return domaincore.ErrInvalidArgument
	}
	// An incomplete initialization may not have registered an Owner yet.
	if r.State == domaincore.InstanceInitialized && r.OwnerPublicKeyVersion == 0 {
		return domaincore.ErrInvalidArgument
	}
	return r.RecordVersion.Validate()
}

func (r InstanceMetadata) ValidateCreate() error {
	if err := r.Validate(); err != nil {
		return err
	}
	if r.State != domaincore.InstanceUninitialized {
		return domaincore.ErrInvalidTransition
	}
	return r.RecordVersion.ValidateCreate()
}

func (r InstanceMetadata) ValidateUpdate(expected domaincore.StateVersion, next InstanceMetadata) error {
	if err := r.Validate(); err != nil {
		return err
	}
	if err := next.Validate(); err != nil {
		return err
	}
	if r.ID != next.ID || r.NodeRole != next.NodeRole || r.Environment != next.Environment {
		return domaincore.ErrImmutableField
	}
	if err := r.RecordVersion.ValidateUpdate(expected, next.RecordVersion); err != nil {
		return err
	}
	if next.OwnerPublicKeyVersion < r.OwnerPublicKeyVersion || !r.State.CanTransitionTo(next.State) {
		return domaincore.ErrInvalidTransition
	}
	// An increase in OwnerPublicKeyVersion still requires the authenticated
	// Owner rotation workflow; this metadata check is not authorization.
	return nil
}

func (r WalletMetadata) Validate() error {
	if err := r.Ref.Validate(); err != nil {
		return err
	}
	if !r.Mode.Valid() || !r.State.Valid() || r.Mode == domaincore.WalletLocalHD && r.State == domaincore.WalletRefreshCommitting {
		return domaincore.ErrInvalidArgument
	}
	return r.RecordVersion.Validate()
}

// ValidateForInstance checks an existing scope and role. It does not check
// runtime readiness, unlock, Agent binding, backup or signing authorization.
func (r WalletMetadata) ValidateForInstance(instance InstanceMetadata) error {
	if err := r.Validate(); err != nil {
		return err
	}
	if err := instance.Validate(); err != nil {
		return err
	}
	if r.Ref.InstanceID != instance.ID {
		return domaincore.ErrScopeMismatch
	}
	if !r.Mode.ValidForRole(instance.NodeRole) {
		return domaincore.ErrInvalidArgument
	}
	if instance.State != domaincore.InstanceInitialized {
		return domaincore.ErrInvalidTransition
	}
	return nil
}

func (r WalletMetadata) ValidateCreate() error {
	if err := r.Validate(); err != nil {
		return err
	}
	if r.State != domaincore.WalletCreatePending {
		return domaincore.ErrInvalidTransition
	}
	return r.RecordVersion.ValidateCreate()
}

func (r WalletMetadata) ValidateUpdate(expected domaincore.StateVersion, next WalletMetadata) error {
	if err := r.Validate(); err != nil {
		return err
	}
	if err := next.Validate(); err != nil {
		return err
	}
	if r.Ref != next.Ref || r.Mode != next.Mode {
		return domaincore.ErrImmutableField
	}
	if err := r.RecordVersion.ValidateUpdate(expected, next.RecordVersion); err != nil {
		return err
	}
	if !r.State.CanTransitionTo(next.State) {
		return domaincore.ErrInvalidTransition
	}
	return nil
}

func validOperationScope(kind domaincore.OperationKind, scope domaincore.OperationScope) bool {
	// Legacy creation records retain instance-only scope. The authenticated
	// request envelope opts into existing-wallet scope; empty is never '*'.
	return kind.Valid() && (kind == domaincore.OperationAuthenticatedRequest || scope.WalletID == "")
}

func (r OperationRecord) Validate() error {
	if err := r.Ref.Validate(); err != nil {
		return err
	}
	if !validOperationScope(r.Kind, r.Ref.Scope) || !r.State.Valid() || len(r.Result) > domaincore.MaxOperationResultBytes {
		return domaincore.ErrInvalidArgument
	}
	switch r.State {
	case domaincore.OperationPending, domaincore.OperationRunning:
		if len(r.Result) != 0 || r.ErrorCode != "" {
			return domaincore.ErrInvalidArgument
		}
	case domaincore.OperationSucceeded:
		if len(r.Result) == 0 || r.ErrorCode != "" {
			return domaincore.ErrInvalidArgument
		}
	case domaincore.OperationFailed:
		if len(r.Result) != 0 || !r.ErrorCode.Valid() || r.ErrorCode == domaincore.ErrCommitUnknown {
			return domaincore.ErrInvalidArgument
		}
	case domaincore.OperationRecoveryRequired:
		if len(r.Result) != 0 || !r.ErrorCode.Valid() {
			return domaincore.ErrInvalidArgument
		}
	}
	// Byte length cannot prove a response is non-secret. Typed application
	// response encoders must enforce that boundary when workflows are introduced.
	return r.RecordVersion.Validate()
}

func (r OperationRecord) ValidateCreate() error {
	if err := r.Validate(); err != nil {
		return err
	}
	if r.State != domaincore.OperationPending {
		return domaincore.ErrInvalidTransition
	}
	return r.RecordVersion.ValidateCreate()
}

func (r OperationRecord) ValidateUpdate(expected domaincore.StateVersion, next OperationRecord) error {
	if err := r.Validate(); err != nil {
		return err
	}
	if err := next.Validate(); err != nil {
		return err
	}
	if r.Ref != next.Ref || r.Kind != next.Kind {
		return domaincore.ErrImmutableField
	}
	if err := r.RecordVersion.ValidateUpdate(expected, next.RecordVersion); err != nil {
		return err
	}
	if !r.State.CanTransitionTo(next.State) {
		return domaincore.ErrInvalidTransition
	}
	return nil
}

func (r IdempotencyRef) Validate() error {
	if err := r.Scope.Validate(); err != nil {
		return err
	}
	if !validOperationScope(r.Kind, r.Scope) || !domaincore.ValidToken(r.CallerID, domaincore.MaxIdentifierBytes) || !domaincore.ValidToken(r.Key, domaincore.MaxIdempotencyKeyBytes) {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

func (r IdempotencyRecord) Validate() error {
	if err := r.Ref.Validate(); err != nil {
		return err
	}
	if !r.OperationID.Valid() || r.BodyHash == [32]byte{} || !domaincore.ValidTime(r.CreatedAt) {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

// ValidateReplay intentionally does not compare candidate.OperationID or its
// timestamp: a retry may propose new values but must reuse the original record.
func (r IdempotencyRecord) ValidateReplay(candidate IdempotencyRecord) error {
	if err := r.Validate(); err != nil {
		return err
	}
	if err := candidate.Validate(); err != nil {
		return err
	}
	if r.Ref != candidate.Ref {
		return domaincore.ErrScopeMismatch
	}
	if r.BodyHash != candidate.BodyHash {
		return domaincore.ErrIdempotencyConflict
	}
	return nil
}

func (r IdempotencyRecord) ValidateOperation(operation OperationRecord) error {
	if err := r.Validate(); err != nil {
		return err
	}
	if err := operation.Validate(); err != nil {
		return err
	}
	if r.Ref.Scope != operation.Ref.Scope || r.OperationID != operation.Ref.OperationID || r.Ref.Kind != operation.Kind {
		return domaincore.ErrScopeMismatch
	}
	return nil
}

func (p PageRequest) Validate() error {
	if p.Limit == 0 || p.Limit > domaincore.MaxPageSize || p.AfterID != "" && !domaincore.ValidToken(p.AfterID, domaincore.MaxIdentifierBytes) {
		return domaincore.ErrInvalidArgument
	}
	return nil
}

func (q WalletQuery) Validate() error {
	if !q.InstanceID.Valid() {
		return domaincore.ErrInvalidArgument
	}
	return q.Page.Validate()
}

func (q OperationQuery) Validate() error {
	if err := q.Scope.Validate(); err != nil {
		return err
	}
	return q.Page.Validate()
}
