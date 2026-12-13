package pairing

import (
	"context"
	"fmt"
	"testing"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

type pagedPeerHistory struct {
	storage.PeeringRepository
	calls int
}

func (r *pagedPeerHistory) List(_ context.Context, instance core.InstanceID, kind model.Kind, after string, limit uint32) ([]model.SignedRecord, error) {
	r.calls++
	var out []model.SignedRecord
	for j := 0; j < 205 && uint32(len(out)) < limit; j++ {
		id := fmt.Sprintf("record-%03d", j)
		if id > after {
			out = append(out, model.SignedRecord{Body: model.Record{Instance: instance, Kind: kind, ID: id}})
		}
	}
	return out, nil
}
func TestPeerHistoryIncludesWalletsAfterRepositoryPage(t *testing.T) {
	r := &pagedPeerHistory{}
	rows, e := peerRecords(context.Background(), r, "local-a", model.WalletBinding)
	if e != nil || len(rows) != 205 || rows[204].Body.ID != "record-204" || r.calls != 3 {
		t.Fatal("revocation could omit later pages", len(rows), r.calls, e)
	}
}
