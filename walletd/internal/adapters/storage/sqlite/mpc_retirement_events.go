//go:build linux || darwin

package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"

	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	crypt "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	store "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

type retirementWire struct{ intent, a, b []byte }

func signedRetirement(ctx context.Context, old m.Record, proofs store.KeygenRetirement, asOf identity.MessageTime) (out retirementWire, err error) {
	intent := proofs.Nomination
	if intent.PreviousID != old.Descriptor.Scope.SessionID || intent.PreviousDescriptor != old.DescriptorHash || intent.CreationID != old.Descriptor.Scope.Operation.WalletCreationID {
		return out, core.ErrScopeMismatch
	}
	out.intent, err = intent.Encode()
	if err != nil {
		return out, err
	}
	digest, err := intent.Hash()
	if err != nil {
		return out, err
	}
	wire, err := canonical.New()
	if err != nil {
		return out, err
	}
	sig, err := crypt.New(wire)
	if err != nil {
		return out, err
	}
	for _, v := range []struct {
		part  m.Participant
		proof identity.SignedPeerEnvelope
		dest  *[]byte
	}{{old.Descriptor.Local, proofs.Local, &out.a}, {old.Descriptor.Policy, proofs.Policy, &out.b}} {
		if m.CheckKeygenRetirement(old, v.part.Device.Role, v.proof, digest, asOf) != nil || sig.VerifyPeerEnvelope(ctx, v.part.Device.Key.PublicKey, v.proof) != nil {
			return out, core.ErrAuthenticationFailed
		}
		*v.dest, err = wire.EncodeSignedPeerEnvelope(v.proof)
		if err != nil {
			return out, err
		}
	}
	return out, nil
}

func (r *mpcStore) PublishKeygenRetirement(ctx context.Context, old m.Record, retirement store.KeygenRetirement, now identity.MessageTime) error {
	return r.scope.use(ctx, func(call context.Context, tx *sql.Tx) error {
		row, e := readMPC(call, tx, old.Descriptor.Scope.SessionID)
		if e != nil {
			return e
		}
		if row.Record != old {
			return core.ErrVersionConflict
		}
		w, e := signedRetirement(call, old, retirement, now)
		if e != nil {
			return e
		}
		result, e := tx.ExecContext(call, "INSERT INTO mpc_keygen_events("+eventColumns+`,kind,successor_id,proposal,local_retirement,policy_retirement)
 SELECT `+eventColumns+`,'OWNER_REAUTH_REQUIRED',?,?,?,? FROM mpc_keygen_events
 WHERE session_id=? AND version=? AND kind='SESSION_STATE'
 AND EXISTS(SELECT 1 FROM mpc_sessions s WHERE s.session_id=mpc_keygen_events.session_id AND s.retirement_id IS NULL)
 AND session_id=(SELECT latest.session_id FROM mpc_keygen_events latest WHERE latest.wallet_id=mpc_keygen_events.wallet_id AND latest.binding_hash=mpc_keygen_events.binding_hash AND latest.creation_id=mpc_keygen_events.creation_id ORDER BY latest.cursor DESC LIMIT 1)
 AND NOT EXISTS
 (SELECT 1 FROM mpc_sessions WHERE session_id=? UNION ALL SELECT 1 FROM mpc_opening_stops WHERE next_id=? OR session_id=?) ON CONFLICT DO NOTHING`,
			retirement.Nomination.NextID, w.intent, w.a, w.b, old.Descriptor.Scope.SessionID, old.Version, retirement.Nomination.NextID, retirement.Nomination.NextID, retirement.Nomination.NextID)
		if e != nil {
			return e
		}
		n, e := result.RowsAffected()
		if e != nil {
			return e
		}
		if n == 1 {
			return nil
		}
		var saved retirementWire
		if e = tx.QueryRowContext(call, "SELECT proposal,local_retirement,policy_retirement FROM mpc_keygen_events WHERE session_id=? AND version=? AND kind='OWNER_REAUTH_REQUIRED'", old.Descriptor.Scope.SessionID, old.Version).Scan(&saved.intent, &saved.a, &saved.b); e != nil {
			return rowError(e)
		}
		if !bytes.Equal(w.intent, saved.intent) || !bytes.Equal(w.a, saved.a) || !bytes.Equal(w.b, saved.b) {
			return core.ErrIdempotencyConflict
		}
		return nil
	})
}

func checkRetirementEvent(ctx context.Context, old m.Record, next string, raw retirementWire) (string, error) {
	intent, e := peering.DecodeKeygenNomination(raw.intent)
	if e != nil || intent.NextID != next {
		return "", core.ErrStorageFailure
	}
	wire, e := canonical.New()
	if e != nil {
		return "", e
	}
	a, e := wire.DecodeSignedPeerEnvelope(raw.a)
	if e != nil {
		return "", core.ErrStorageFailure
	}
	b, e := wire.DecodeSignedPeerEnvelope(raw.b)
	if e != nil {
		return "", core.ErrStorageFailure
	}
	if _, e = signedRetirement(ctx, old, store.KeygenRetirement{Nomination: intent, Local: a, Policy: b}, identity.MaxMessageTime); e != nil {
		return "", core.ErrStorageFailure
	}
	digest, e := intent.Hash()
	if e != nil {
		return "", e
	}
	return hex.EncodeToString(digest[:]), nil
}
