package outbox

import (
	"context"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	op "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/operations"

	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/outbox"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"time"
)

// Delivery contains the exact author signature and a receipt for one attempt.
// A lost acknowledgement can change Claim on retry, never the event.
type Delivery struct {
	Claim    model.Claim
	Envelope model.Envelope
}

func (s *Service) ClaimDelivery(c context.Context, tx storage.TxPorts, chain audit.Chain, d model.Destination, worker string) ([]Delivery, error) {
	now := s.now()
	items, e := tx.Outbox().ClaimDestination(c, chain, d, worker, now, now.Add(s.lease), 8)
	if e != nil || len(items) == 0 {
		return nil, e
	}
	identity, e := tx.InstanceIdentity().GetIdentity(c, chain.Wallet.InstanceID)
	if e != nil {
		return nil, e
	}
	var result []Delivery
	for _, item := range items {
		signed, e := tx.Audits().Get(c, chain, item.Ref.EventID)
		if e != nil {
			return nil, e
		}
		result = append(result, Delivery{item.Claim(), model.Envelope{Signed: signed, AuditKey: identity.AuditPublicKey}})
	}
	return result, nil
}

// Dispatch projects committed local CLI events into a durable consumer inbox.
// A peer sink may use the same boundaries: send after Claim commits, then Ack.
func (s *Service) Dispatch(ctx context.Context, db storage.UnitOfWork, chain audit.Chain, d model.Destination, send func(context.Context, Delivery) error) error {
	release, e := op.Enter(ctx, op.Outbox, "")
	if e != nil {
		return e
	}
	defer release()
	var batch []Delivery
	e = db.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		var e error
		batch, e = s.ClaimDelivery(tx.Context(), tx, chain, d, "outbox-dispatch")
		return e
	})
	if e != nil {
		return e
	}
	for _, v := range batch {
		deliveryErr := send(ctx, v)
		e = db.WithinTransaction(ctx, func(tx storage.TxPorts) error {
			if deliveryErr != nil {
				delay := min(5*time.Minute, time.Second*(1<<min(v.Claim.Generation, 8)))
				return s.Retry(tx.Context(), tx, v.Claim, s.now().Add(delay), model.DestinationUnavailable)
			}
			return s.Delivered(tx.Context(), tx, v.Claim)
		})
		if e != nil {
			return e
		}
	}
	return nil
}
