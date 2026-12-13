package storage

import "context"

type peerAdmission struct{}

// PeerAdmission permits bounded waiting before entering a top-level UOW when
// independent sockets share one instance. It never retries a callback, a
// write, an unknown commit or a network send. Ordinary callers stay fail-fast.
func PeerAdmission(ctx context.Context) context.Context {
	return context.WithValue(ctx, peerAdmission{}, true)
}
func MayWaitForPeerAdmission(ctx context.Context) bool {
	ok, _ := ctx.Value(peerAdmission{}).(bool)
	return ok
}

type workerAdmission struct{}

// WorkerAdmission identifies independent scheduled work. Foreground requests
// may wait for this holder to finish, without replaying any transaction.
func WorkerAdmission(ctx context.Context) context.Context {
	return context.WithValue(PeerAdmission(ctx), workerAdmission{}, true)
}
func IsWorker(ctx context.Context) bool { v, _ := ctx.Value(workerAdmission{}).(bool); return v }
