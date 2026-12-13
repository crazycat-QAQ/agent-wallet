package recovery

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	mg "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/recovery"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/auth"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/crypto"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	files "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/recovery"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"time"
)

type Owner interface {
	auth.OwnerAuthenticator
	CurrentOwner(context.Context, storage.TxPorts, identity.PrincipalContext) (identity.OwnerCredential, error)
}
type Service struct {
	WalletReadiness func(context.Context, core.WalletRef) string
	HD              interface {
		Verify(context.Context, wallet.LocalHDRecoveryPackage, wallet.LocalHDBackupIdentity, secret.SecretBytes) (wallet.LocalHDBackupMetadata, error)
	}
	Inventory   Inventory
	Instance    core.InstanceID
	Role        core.NodeRole
	Environment string
	Owner       Owner
	Authorize   auth.APIAuthorizer
	Replay      auth.ReplayGuard
	Codec       protocol.ManagementCodec
	CMP         mpc.RecoveryCodec
	Registry    crypto.BackupKeyRegistry
	Library     string
	Encoding    uint32
	OpenKey     func(context.Context, core.WalletRef, [32]byte) (secret.WalletKeyHandle, error)
	Cipher      crypto.EnvelopeCipher
}
type source struct {
	id     model.Identity
	packet string
}

func (s *Service) source(tx storage.TxPorts, b mg.Body) (out source, err error) {
	c := tx.Context()
	ref := b.WalletRef()
	w, e := tx.Wallets().Get(c, ref)
	if e != nil {
		return out, e
	}
	if w.Version != b.ExpectedVersion {
		return out, core.ErrVersionConflict
	}
	rec, material, e := tx.MPCConfigs().ActiveSource(c, ref)
	if e != nil {
		return out, e
	}
	d := rec.Descriptor
	scope, e := mpc.ConfigScopeFor(d, s.Role)
	if e != nil {
		return out, e
	}
	var protection wallet.BackupProtection
	creation := core.OperationID(d.Scope.Operation.WalletCreationID)
	refreshed := d.Scope.Operation.Kind == m.Refresh
	if refreshed {
		v, e := tx.Refresh().Get(c, d.Scope.SessionID)
		if e != nil {
			return out, e
		}
		creation = v.Creation
		if v.Grant.Body.Action == "mpc.recovery.replace" {
			rep, x := tx.DeviceRecovery().Replacement(c, ref)
			if x != nil || !rep.Confirmed || rep.Session != d.Scope.SessionID {
				return out, core.ErrInvalidTransition
			}
			protection = rep.Intent.Source.Protection
			if s.Role == core.RolePolicy {
				protection = rep.Intent.PolicyProtection
			}
		}
	}
	if refreshed && !protection.Valid() {
		// After a device replacement the new Local does not own CREATE1. Use the
		// replacement's authorized protection, not the package's own declaration.
		x, e := tx.DeviceRecovery().Replacement(c, ref)
		if e == nil && x.Confirmed && x.Intent.Source.Creation == creation && x.Intent.Binding.Devices.Local == d.Local.Device && x.Intent.Binding.Devices.Policy == d.Policy.Device {
			protection = x.Intent.Source.Protection
			if s.Role == core.RolePolicy {
				protection = x.Intent.PolicyProtection
			}
		} else if e != nil && !errors.Is(e, core.ErrNotFound) {
			return out, e
		}
	}
	if !protection.Valid() {
		row, e := tx.OwnerTasks().Get(c, b.Instance, creation)
		if e != nil {
			return out, e
		}
		if !refreshed && row.SessionID != d.Scope.SessionID {
			return out, core.ErrScopeMismatch
		}
		protection = row.Task.BackupFor(s.Role)
	}
	if material.Config != b.ConfigID || material.Backup != b.PackageHash || material.Public.Parties != d.Scope.ParticipantSet {
		return out, core.ErrScopeMismatch
	}
	id := mpc.BackupIdentity{Scope: scope, Protection: protection, CreationID: creation, SessionID: d.Scope.SessionID, CreatedAt: d.CreatedAt, ConfigID: material.Config, ChainHash: material.Public.Chain, Root: material.Public.Root}
	out.id = id.Inventory(s.Encoding, s.Library)
	out.packet = hex.EncodeToString(material.Backup[:])
	return out, out.id.Validate()
}
func backupIdentity(i model.MPCIdentity) mpc.BackupIdentity {
	return mpc.BackupIdentity{Scope: mpc.ConfigScope{ProtocolID: i.Protocol, Environment: i.Environment, WalletID: i.Wallet, KeyRef: i.KeyRef, LocalInstance: i.LocalInstance, PolicyInstance: i.PolicyInstance, LocalParty: i.LocalParty, PolicyParty: i.PolicyParty, Role: i.Role}, Protection: i.Protection, CreationID: i.Creation, SessionID: i.Session, CreatedAt: i.CreatedAt, ConfigID: i.Config, ChainHash: i.Chain, Root: i.Root}
}
func (s *Service) owner(ctx context.Context, q mg.Request) (identity.PrincipalContext, identity.MessageDigest, error) {
	return s.ownerAs(ctx, q, q.Body.Action)
}
func (s *Service) ownerAs(ctx context.Context, q mg.Request, action identity.APIAction) (identity.PrincipalContext, identity.MessageDigest, error) {
	b := q.Body
	h, e := s.Codec.HashManagement(b)
	if e != nil {
		return nil, h, e
	}
	m := q.Proof.Message
	r, _ := action.Permission()
	if b.Instance != s.Instance || b.Environment != s.Environment || m.Header.BodyHash != h || m.Header.BodyType != r.BodyType || m.Header.Resource != b.Resource() || m.Header.Environment != b.Environment || m.Request.RequestID != string(b.Operation) {
		return nil, h, core.ErrScopeMismatch
	}
	p, e := s.Owner.VerifyOwnerCommand(ctx, q.Proof)
	if e == nil {
		e = s.Authorize.Authorize(ctx, p, action, b.Resource())
	}
	return p, h, e
}
func (s *Service) Run(ctx context.Context, q mg.Request, in mg.Input) (mg.Result, error) {
	var out mg.Result
	b := q.Body
	if b.Action == "wallet.readiness" {
		if s.WalletReadiness == nil || in.Password.Len()+in.RecoveryKey.Len()+in.Package.Len()+in.Mnemonic.Len()+in.Passphrase.Len() != 0 {
			return out, core.ErrInvalidArgument
		}
		p, _, e := s.owner(ctx, q)
		if e != nil {
			return out, e
		}
		state := s.WalletReadiness(ctx, b.WalletRef())
		e = s.Inventory.DB.WithinTransaction(ctx, func(tx storage.TxPorts) error { _, e := s.Owner.CurrentOwner(tx.Context(), tx, p); return e })
		if e != nil {
			return out, e
		}
		return mg.Result{State: state, OperationID: b.Operation}, nil
	}
	if b.Action == mg.BackupList {
		return s.list(ctx, q, in)
	}
	if b.Action == mg.CandidateStatus || b.Action == mg.MPCCandidateStatus {
		return s.candidateStatus(ctx, q, in)
	}
	if b.Action == mg.HDHealth || b.Action == mg.MPCHealth {
		return s.health(ctx, q, in)
	}
	if b.Action == mg.MPCVerify || b.Action == mg.VerifyStored {
		return s.verify(ctx, q, in, b.Action)
	}
	if b.Action != mg.MPCBackup && b.Action != mg.MPCRestore {
		return out, core.ErrInvalidArgument
	}
	if in.RecoveryKey.Len() != 32 || in.Password.Len()+in.Mnemonic.Len()+in.Passphrase.Len()+in.Package.Len() != 0 {
		return out, core.ErrInvalidArgument
	}
	principal, hash, e := s.owner(ctx, q)
	if e != nil {
		return out, e
	}
	if s.Inventory.Files == nil {
		return out, core.ErrStorageUnavailable
	}
	var src source
	var pkg wallet.ConfigBackup
	e = s.Inventory.DB.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		var x error
		src, x = s.source(tx, b)
		if x != nil {
			return x
		}
		if b.Action == mg.MPCBackup {
			generation, x := tx.Refresh().Get(tx.Context(), src.id.MPC.Session)
			if x == nil {
				pkg, x = tx.Refresh().Packet(tx.Context(), generation.Descriptor.Scope.SessionID)
				if x != nil {
					return x
				}
				if pkg.Hash() != b.PackageHash {
					return core.ErrScopeMismatch
				}
				return nil
			}
			if !errors.Is(x, core.ErrNotFound) {
				return x
			}
			v, x := tx.MPCConfigs().Backup(tx.Context(), src.id.MPC.Session)
			if x != nil {
				return x
			}
			if !v.Verified || v.Package.Hash() != b.PackageHash {
				return core.ErrRecoveryPackageInvalid
			}
			pkg = v.Package
		}
		return nil
	})
	if e != nil {
		return out, e
	}
	if b.Action == mg.MPCRestore {
		packet, x := s.Inventory.Read(ctx, src.id, src.packet)
		if x != nil {
			return out, x
		}
		pkg, e = wallet.NewConfigBackup(packet.Ciphertext)
		if e != nil {
			return out, e
		}
	}
	grant, e := s.Registry.Open(ctx, src.id.MPC.Protection, in.RecoveryKey)
	if e != nil {
		return out, e
	}
	defer grant.Close()
	plain, e := s.CMP.Restore(ctx, backupIdentity(src.id.MPC), pkg, grant)
	if e != nil {
		return out, e
	}
	defer plain.Destroy()
	check := func(tx storage.TxPorts) error {
		if _, e := s.Owner.CurrentOwner(tx.Context(), tx, principal); e != nil {
			return e
		}
		cur, e := s.source(tx, b)
		if e != nil {
			return e
		}
		if cur != src {
			return core.ErrVersionConflict
		}
		return nil
	}
	state := "STORED"
	var encrypted secret.EncryptedSecretEnvelope
	var aad secret.SecretAAD
	var meta model.Metadata
	if b.Action == mg.MPCBackup {
		file := model.Envelope{Version: 1, Identity: src.id, Ciphertext: pkg.Bytes()}
		profile := ""
		e = s.Inventory.DB.WithinTransaction(ctx, func(tx storage.TxPorts) error {
			if e := check(tx); e != nil {
				return e
			}
			old, x := tx.Recovery().Package(tx.Context(), b.WalletRef(), src.packet)
			if errors.Is(x, core.ErrNotFound) {
				return nil
			}
			if x != nil {
				return x
			}
			if old.Identity != src.id {
				return core.ErrScopeMismatch
			}
			profile = old.Placement.Profile
			return nil
		})
		if e != nil {
			return out, e
		}
		place, e := files.Publish(ctx, s.Inventory.Files, profile, src.id.MPC.Session, file, func(d model.Envelope) error {
			if d.Identity != src.id || d.ID() != src.packet {
				return core.ErrScopeMismatch
			}
			rp, e := wallet.NewConfigBackup(d.Ciphertext)
			if e != nil {
				return e
			}
			opened, e := s.CMP.Restore(ctx, backupIdentity(src.id.MPC), rp, grant)
			opened.Destroy()
			return e
		})
		if e != nil {
			return out, e
		}
		meta = model.Metadata{Placement: place, ID: src.packet, Identity: src.id, Location: src.packet, CreatedAt: time.UnixMilli(int64(src.id.MPC.CreatedAt)).UTC()}
	} else {
		state = "CANDIDATE_STAGED"
		aad = candidateAAD(src.id, b.Operation)
		key, x := s.OpenKey(ctx, b.WalletRef(), b.ConfigID)
		if x != nil {
			return out, x
		}
		defer key.Destroy()
		encrypted, e = s.Cipher.Encrypt(ctx, plain, aad, key)
		if e != nil {
			return out, e
		}
	}
	replay, e := s.Replay.Execute(ctx, principal, identity.ReplayExecution{OperationID: b.Operation, BodyType: q.Proof.Message.Header.BodyType, BodyHash: hash}, func(c context.Context, tx storage.TxPorts, _ core.OperationRef) ([]byte, error) {
		if e := check(tx); e != nil {
			return nil, e
		}
		if b.Action == mg.MPCBackup {
			if e := tx.Recovery().PutPackage(c, meta); e != nil {
				return nil, e
			}
		}
		if b.Action == mg.MPCRestore {
			if _, e := tx.Secrets().Put(c, aad.Secret, nil, encrypted); e != nil {
				return nil, e
			}
		}
		return json.Marshal(mg.Result{State: state, OperationID: b.Operation, PackageID: src.packet})
	})
	if e != nil {
		return out, e
	}
	if json.Unmarshal(replay.Operation.Result, &out) != nil || out.OperationID != b.Operation || out.State != state {
		return mg.Result{}, core.ErrStorageFailure
	}
	return out, nil
}
func candidateAAD(id model.Identity, op core.OperationID) secret.SecretAAD {
	// Separate key namespace; normal Config lookup uses the generation's hex ID.

	h := sha256.Sum256([]byte("walletd/restore-candidate/v1\x00" + string(op)))
	r := id.Wallet()
	return secret.SecretAAD{Secret: secret.SecretKey{Scope: secret.SecretScope{Kind: secret.ScopeWallet, InstanceID: r.InstanceID, WalletID: r.WalletID}, Type: secret.SecretMPCConfig, LogicalKey: "restore-" + hex.EncodeToString(h[:24])}, Environment: id.Environment(), NodeRole: id.MPC.Role, KeyRef: id.MPC.KeyRef, ActiveConfigID: hex.EncodeToString(id.MPC.Config[:]), DataKeyVersion: 1, EnvelopeVersion: secret.EnvelopeV1}
}
