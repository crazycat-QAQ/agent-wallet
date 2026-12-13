package pairing

import (
	"context"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// A repository page is not the complete device/wallet set. Revocation and
// credential-generation checks must include every row in this transaction's
// stable snapshot, including histories beyond the first page.
func peerRecords(ctx context.Context, repo storage.PeeringRepository, instance core.InstanceID, kind model.Kind) ([]model.SignedRecord, error) {
	var out []model.SignedRecord
	after := ""
	for {
		page, e := repo.List(ctx, instance, kind, after, 100)
		if e != nil {
			return nil, e
		}
		for _, r := range page {
			if r.Body.Instance != instance || r.Body.Kind != kind || r.Body.ID <= after {
				return nil, core.ErrStorageFailure
			}
			after = r.Body.ID
			out = append(out, r)
		}
		if len(page) < 100 {
			return out, nil
		}
	}
}
