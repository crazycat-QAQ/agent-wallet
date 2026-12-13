//go:build linux || darwin

package sqlite

import (
	"context"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

type transactionPorts struct {
	scope           *transactionScope
	instances       *instanceRepository
	wallets         *walletRepository
	operations      *operationRepository
	idempotency     *idempotencyRepository
	instanceKeys    *instanceKeyEnvelopeStore
	walletKeys      *walletKeyEnvelopeStore
	secrets         *secretBlobStore
	passwordChanges *passwordChangeRepository
	identity        *instanceIdentityRepository
	credentials     *identityRepository
	replay          *replayRepository
	rotations       *credentialRotationRepository
	localHD         *localHDRepository
	addresses       *addressRepository
	policies        *policyRepository
	nonces          *nonceRepository
	transactions    *transactionRepository
	audits          *auditRepository
	outbox          *outboxRepository
	journal         *journalRepository
	quota           *quotaRepository
	observations    *observationRepository
	replacements    *replacementRepository
	reconciliation  *reconciliationRepository
}

func newTransactionPorts(scope *transactionScope) *transactionPorts {
	return &transactionPorts{
		scope: scope, instances: &instanceRepository{scope}, wallets: &walletRepository{scope}, identity: &instanceIdentityRepository{scope}, credentials: &identityRepository{scope}, replay: &replayRepository{scope},
		operations: &operationRepository{scope}, idempotency: &idempotencyRepository{scope},
		instanceKeys: &instanceKeyEnvelopeStore{scope}, walletKeys: &walletKeyEnvelopeStore{scope}, secrets: &secretBlobStore{scope}, passwordChanges: &passwordChangeRepository{scope},
		rotations:      &credentialRotationRepository{scope},
		localHD:        &localHDRepository{scope},
		addresses:      &addressRepository{scope},
		policies:       &policyRepository{scope},
		nonces:         &nonceRepository{scope},
		transactions:   &transactionRepository{scope},
		audits:         &auditRepository{scope},
		outbox:         &outboxRepository{scope},
		journal:        &journalRepository{scope},
		quota:          &quotaRepository{scope},
		observations:   &observationRepository{scope},
		replacements:   &replacementRepository{scope},
		reconciliation: &reconciliationRepository{scope},
	}
}

func (t *transactionPorts) Context() context.Context { return t.scope.ctx }

func (t *transactionPorts) Instances() storageports.InstanceRepository { return t.instances }

func (t *transactionPorts) Wallets() storageports.WalletRepository { return t.wallets }

func (t *transactionPorts) Operations() storageports.OperationRepository { return t.operations }

func (t *transactionPorts) Idempotency() storageports.IdempotencyRepository { return t.idempotency }

func (t *transactionPorts) InstanceKeys() storageports.InstanceKeyEnvelopeStore {
	return t.instanceKeys
}

func (t *transactionPorts) WalletKeys() storageports.WalletKeyEnvelopeStore { return t.walletKeys }

func (t *transactionPorts) Secrets() storageports.SecretBlobStore { return t.secrets }

type instanceKeyEnvelopeStore struct{ scope *transactionScope }

type walletKeyEnvelopeStore struct{ scope *transactionScope }

type secretBlobStore struct{ scope *transactionScope }

var _ storageports.InstanceKeyEnvelopeStore = (*instanceKeyEnvelopeStore)(nil)

var _ storageports.WalletKeyEnvelopeStore = (*walletKeyEnvelopeStore)(nil)

var _ storageports.SecretBlobStore = (*secretBlobStore)(nil)

type instanceRepository struct{ scope *transactionScope }

type walletRepository struct{ scope *transactionScope }

type operationRepository struct{ scope *transactionScope }

type idempotencyRepository struct{ scope *transactionScope }

var _ storageports.TxPorts = (*transactionPorts)(nil)

var _ storageports.InstanceRepository = (*instanceRepository)(nil)

var _ storageports.WalletRepository = (*walletRepository)(nil)

var _ storageports.OperationRepository = (*operationRepository)(nil)

var _ storageports.IdempotencyRepository = (*idempotencyRepository)(nil)

func (t *transactionPorts) PasswordChanges() storageports.PasswordChangeRepository {
	return t.passwordChanges
}

func (t *transactionPorts) InstanceIdentity() storageports.InstanceIdentityRepository {
	return t.identity
}

func (t *transactionPorts) Identity() storageports.IdentityRepository { return t.credentials }

func (t *transactionPorts) Replay() storageports.ReplayRepository { return t.replay }

func (t *transactionPorts) Rotations() storageports.CredentialRotationRepository { return t.rotations }

func (t *transactionPorts) LocalHD() storageports.LocalHDRepository { return t.localHD }

func (t *transactionPorts) Addresses() storageports.AddressRepository { return t.addresses }

func (t *transactionPorts) Policies() storageports.PolicyRepository { return t.policies }

func (t *transactionPorts) Nonces() storageports.NonceRepository { return t.nonces }

func (t *transactionPorts) Transactions() storageports.TransactionRepository { return t.transactions }

func (t *transactionPorts) Audits() storageports.AuditRepository { return t.audits }

func (t *transactionPorts) Outbox() storageports.OutboxRepository { return t.outbox }

func (t *transactionPorts) Journal() storageports.CriticalJournal { return t.journal }

func (t *transactionPorts) Quota() storageports.QuotaRepository { return t.quota }

func (t *transactionPorts) Observations() storageports.ObservationRepository { return t.observations }

func (t *transactionPorts) Replacements() storageports.ReplacementRepository { return t.replacements }

func (t *transactionPorts) Reconciliation() storageports.ReconciliationRepository {
	return t.reconciliation
}
func (t *transactionPorts) Management() storageports.ManagementRepository {
	return &managementRepository{t.scope}
}

func (t *transactionPorts) Pairings() storageports.PairingRepository {
	return &pairingRepository{t.scope}
}

func (t *transactionPorts) Peering() storageports.PeeringRepository {
	return &peeringRepository{t.scope}
}
