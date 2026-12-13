package recovery

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	mg "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	peer "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/recovery"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	files "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/recovery"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"time"
)

// Health describes the last semantic verification of this exact object. Each
// query also checks current ownership and reads the indexed file for damage.
func (s *Service) health(ctx context.Context, q mg.Request, in mg.Input) (mg.Result, error) {
	var out mg.Result
	if in.Password.Len()+in.Mnemonic.Len()+in.Passphrase.Len()+in.Package.Len()+in.RecoveryKey.Len() != 0 {
		return out, core.ErrInvalidArgument
	}
	p, _, e := s.owner(ctx, q)
	if e != nil {
		return out, e
	}
	b := q.Body
	return s.checkHealth(ctx, b, func(tx storage.TxPorts) error { _, e := s.Owner.CurrentOwner(tx.Context(), tx, p); return e }, false)
}

// checkHealth reuses the same source identity and semantic evidence for the
// Owner read and the scheduled, read-only probe. I/O is outside the writer.
func (s *Service) checkHealth(ctx context.Context, b mg.Body, authorize func(storage.TxPorts) error, persist bool) (out mg.Result, err error) {
	started := time.Now().UTC()
	var src source
	e := s.Inventory.DB.WithinTransaction(ctx, func(tx storage.TxPorts) error { var x error; src, x = s.expected(tx, b); return x })
	if e != nil {
		return out, e
	}
	readErr := s.inspectBackup(ctx, src, &out)
	e = s.Inventory.DB.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		if x := authorize(tx); x != nil {
			return x
		}
		cur, x := s.expected(tx, b)
		if x != nil {
			return x
		}
		if cur != src {
			return core.ErrVersionConflict
		}
		out.State = "UNVERIFIED"
		out.OperationID = b.Operation
		v, x := tx.Recovery().LatestVerification(tx.Context(), b.WalletRef(), src.packet)
		if x == nil {
			if v.Identity != src.id {
				return core.ErrScopeMismatch
			}
			out.State = v.State
			out.VerifiedAt = v.CheckedAt.UTC().Format("2006-01-02T15:04:05.999999999Z07:00")
			out.VerificationOperation = v.Operation
			if out.State == "VERIFIED" {
				out.State = "HEALTHY"
			}
		} else if !errors.Is(x, core.ErrNotFound) {
			return x
		} else if src.id.Kind == model.LocalHD && readErr == nil {
			meta, e := tx.Recovery().Package(tx.Context(), src.id.Wallet(), src.packet)
			if e != nil {
				return e
			}
			if meta.Placement.Profile != "" {
				out.State = "HEALTHY"
				out.VerifiedAt = time.UnixMilli(int64(meta.Placement.VerifiedAt)).UTC().Format(time.RFC3339Nano)
				out.VerificationOperation = core.OperationID(meta.Placement.Receipt.Object.Task)
			} else {
				proof, e := tx.LocalHD().GetBackupVerification(tx.Context(), b.WalletRef())
				if e == nil && proof.PackageHash == b.PackageHash && proof.Backup.Identity == src.id.HD {
					out.State = "HEALTHY"
					out.VerifiedAt = proof.VerifiedAt.Format(time.RFC3339Nano)
					out.VerificationOperation = proof.VerificationID
				} else if e != nil && !errors.Is(e, core.ErrNotFound) {
					return e
				}
			}
		} else if src.id.Kind == model.MPC {
			operation, x := tx.Refresh().Get(tx.Context(), src.id.MPC.Session)
			if x == nil {
				i := 0
				if s.Role == core.RolePolicy {
					i = 1
				}
				ready := operation.Statements[i]
				if ready.Package != b.PackageHash || ready.Config != b.ConfigID || operation.Statements[5].Step != 6 {
					return core.ErrInvalidTransition
				}
				out.State = "HEALTHY"
				out.VerifiedAt = time.UnixMilli(int64(ready.CheckedAt)).UTC().Format(time.RFC3339Nano)
				out.VerificationOperation = core.OperationID(src.id.MPC.Session)
			} else {
				if !errors.Is(x, core.ErrNotFound) {
					return x
				}
				backup, x := tx.MPCConfigs().Backup(tx.Context(), src.id.MPC.Session)
				if x != nil {
					return x
				}
				if backup.FileVerifiedAt != 0 && backup.Package.Hash() == b.PackageHash {
					out.State = "HEALTHY"
					out.VerifiedAt = time.UnixMilli(int64(backup.FileVerifiedAt)).UTC().Format(time.RFC3339Nano)
					out.VerificationOperation = src.id.MPC.Creation
				}
			}
		}
		if readErr != nil {
			out.State = verificationState(readErr)
		}
		if persist {
			return tx.Recovery().SaveCheck(tx.Context(), b.WalletRef(), storage.MaintenanceCheck{Kind: "backup", Subject: src.packet, State: out.State, CheckedAt: started, VerifiedAt: out.VerifiedAt, Locations: out.Locations})
		}
		check, x := tx.Recovery().Check(tx.Context(), b.WalletRef(), "backup", src.packet)
		if x == nil {
			out.LastBackgroundCheck = check.CheckedAt.Format(time.RFC3339Nano)
			out.BackgroundState = check.State
		} else if !errors.Is(x, core.ErrNotFound) {
			return x
		}
		return nil
	})
	if e != nil {
		return mg.Result{}, e
	}
	return out, nil
}

func (s *Service) inspectBackup(ctx context.Context, src source, out *mg.Result) error {
	var meta model.Metadata
	err := s.Inventory.DB.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		var e error
		meta, e = tx.Recovery().Package(tx.Context(), src.id.Wallet(), src.packet)
		return e
	})
	if err != nil {
		return err
	}
	if meta.Identity != src.id {
		return core.ErrScopeMismatch
	}
	loc, ok := s.Inventory.Files.(files.Locations)
	if !ok || meta.Placement.Profile == "" {
		_, e := s.Inventory.Read(ctx, src.id, src.packet)
		return e
	}
	out.Locations = map[string]string{}
	observed := loc.InspectLocations(ctx, meta)
	for _, key := range []string{"local", meta.Placement.Profile} {
		if key == "local" && !meta.Placement.Local {
			continue
		}
		e, present := observed[key]
		if !present {
			e = core.ErrStorageUnavailable
		}
		state := "READABLE"
		if e != nil {
			state = verificationState(e)
			if err == nil {
				err = e
			}
		}
		out.Locations[key] = state
	}
	return err
}

// A fresh Owner read can reconcile an earlier durable candidate without reopening secrets.
func (s *Service) candidateStatus(ctx context.Context, q mg.Request, in mg.Input) (mg.Result, error) {
	var out mg.Result
	if in.Password.Len()+in.Mnemonic.Len()+in.Passphrase.Len()+in.Package.Len()+in.RecoveryKey.Len() != 0 {
		return out, core.ErrInvalidArgument
	}
	p, _, e := s.owner(ctx, q)
	if e != nil {
		return out, e
	}
	b := q.Body
	e = s.Inventory.DB.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		if _, e := s.Owner.CurrentOwner(tx.Context(), tx, p); e != nil {
			return e
		}
		src, e := s.expected(tx, b)
		if e != nil {
			return e
		}
		if b.Action == mg.CandidateStatus {
			v, e := tx.Recovery().HD(tx.Context(), b.WalletRef(), b.Creation)
			if e != nil {
				return e
			}
			if v.PackageHash != b.PackageHash || v.Source.Identity != src.id.HD {
				return core.ErrScopeMismatch
			}
		} else {
			op := b.Ref()
			op.OperationID = b.Creation
			r, e := tx.Operations().Get(tx.Context(), op)
			if e != nil {
				return e
			}
			var saved mg.Result
			if r.State != core.OperationSucceeded || json.Unmarshal(r.Result, &saved) != nil || saved.OperationID != b.Creation || saved.State != "CANDIDATE_STAGED" || saved.PackageID != src.packet {
				return core.ErrScopeMismatch
			}
			aad := candidateAAD(src.id, b.Creation)
			enc, _, e := tx.Secrets().Get(tx.Context(), aad.Secret)
			if e != nil {
				return e
			}
			a, e := secret.BuildWalletSecretAAD(aad)
			if e != nil {
				return e
			}
			hash, e := a.Hash()
			if e != nil || hash != enc.AADHash {
				return core.ErrScopeMismatch
			}
		}
		out = mg.Result{OperationID: b.Creation, State: "CANDIDATE_STAGED", PackageID: src.packet}
		return nil
	})
	if e != nil {
		return mg.Result{}, e
	}
	return out, nil
}

func (s *Service) list(ctx context.Context, q mg.Request, in mg.Input) (mg.Result, error) {
	var out mg.Result
	if in.Password.Len()+in.Mnemonic.Len()+in.Passphrase.Len()+in.Package.Len()+in.RecoveryKey.Len() != 0 {
		return out, core.ErrInvalidArgument
	}
	p, _, e := s.owner(ctx, q)
	if e != nil {
		return out, e
	}
	b := q.Body
	e = s.Inventory.DB.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		if _, x := s.Owner.CurrentOwner(tx.Context(), tx, p); x != nil {
			return x
		}
		rows, x := tx.Recovery().List(tx.Context(), b.WalletRef(), b.AfterID, int(b.Limit))
		if x != nil {
			return x
		}
		for _, row := range rows {
			if row.Identity.Environment() != s.Environment {
				return core.ErrScopeMismatch
			}
			item := mg.BackupItem{PackageID: row.ID, KeyRef: row.Identity.HD.Binding.KeyRef, Role: s.Role, CreatedAt: row.CreatedAt}
			if row.Identity.Kind == model.MPC {
				m := row.Identity.MPC
				if m.Role != s.Role {
					return core.ErrScopeMismatch
				}
				item.KeyRef = m.KeyRef
				item.ConfigID = hex.EncodeToString(m.Config[:])
				item.Source, x = json.Marshal(m)
				if x != nil {
					return x
				}
			}
			if row.Placement.Profile != "" {
				if lookup, ok := s.Inventory.Files.(interface {
					Endpoint(string) (model.Endpoint, bool)
				}); ok {
					if endpoint, found := lookup.Endpoint(row.Placement.Profile); found {
						item.Endpoint, x = json.Marshal(endpoint)
						if x != nil {
							return x
						}
					}
				}
				var proof any
				var latest *model.Verification
				verified, x := tx.Recovery().LatestVerification(tx.Context(), b.WalletRef(), row.ID)
				if x == nil {
					latest = &verified
				} else if !errors.Is(x, core.ErrNotFound) {
					return x
				}
				if row.Identity.Kind == model.MPC {
					sid := row.Identity.MPC.Session
					fv, x := tx.Refresh().Get(tx.Context(), sid)
					if x == nil {
						proof = fv.Statements
					} else if errors.Is(x, core.ErrNotFound) {
						rec, x := tx.Peering().Get(tx.Context(), b.Instance, peer.CreationRecord, string(row.Identity.MPC.Creation))
						if x != nil {
							return x
						}
						proof = rec
					} else {
						return x
					}
				}
				item.Manifest, x = json.Marshal(struct {
					Package    model.Metadata
					Activation any
					LastCheck  *model.Verification `json:",omitempty"`
				}{row, proof, latest})
				if x != nil {
					return x
				}
			}
			out.Backups = append(out.Backups, item)
		}
		if len(rows) == int(b.Limit) {
			out.NextCursor = rows[len(rows)-1].ID
		}
		return nil
	})
	if e != nil {
		return mg.Result{}, e
	}
	out.OperationID = b.Operation
	return out, nil
}

// CheckActiveBackup never opens an Owner input or manufactures a new verification.
func (s *Service) CheckActiveBackup(ctx context.Context, ref core.WalletRef) error {
	var b mg.Body
	b.Instance = ref.InstanceID
	b.Wallet = ref.WalletID
	e := s.Inventory.DB.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		w, e := tx.Wallets().Get(c, ref)
		if e != nil {
			return e
		}
		b.ExpectedVersion = w.Version
		if w.Mode == core.WalletLocalHD {
			v, e := tx.LocalHD().GetBackupVerification(c, ref)
			if e != nil {
				return e
			}
			b.PackageHash = v.PackageHash
		} else {
			_, mat, e := tx.MPCConfigs().ActiveSource(c, ref)
			if e != nil {
				return e
			}
			if mat.Config == ([32]byte{}) {
				return core.ErrNotFound
			}
			b.ConfigID = mat.Config
			b.PackageHash = mat.Backup
		}
		return nil
	})
	if e != nil {
		return e
	}
	_, e = s.checkHealth(ctx, b, func(storage.TxPorts) error { return nil }, true)
	return e
}
