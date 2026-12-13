package evm

import model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/reconciliation"

type ReconciliationCodec interface {
	EncodeFinality(model.Finality) ([]byte, error)
	DecodeFinality([]byte) (model.Finality, error)
	HashFinality(model.Finality) ([32]byte, error)
	EncodeObservation(model.Observation) ([]byte, error)
	DecodeObservation([]byte) (model.Observation, error)
	HashObservation(model.Observation) ([32]byte, error)
}
