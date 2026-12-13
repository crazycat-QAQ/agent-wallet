package evm

import model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"

type BroadcastReportCodec interface {
	EncodeBroadcastReport(model.BroadcastReport) ([]byte, error)
	DecodeBroadcastReport([]byte) (model.BroadcastReport, error)
	HashBroadcastReport(model.BroadcastReport) ([32]byte, error)
}
