package operations

import "context"

// Resource names are a closed vocabulary. Scope is local admission state only.
type Resource uint8

const (
	Agent Resource = iota
	Auth
	Wallet
	MPC
	Pairing
	Recovery
	RPC
	Key
	Outbox
	Ingress
	Resources
)

type Admission interface {
	Acquire(Resource, string) (func(), error)
}
type contextKey struct{}

func BeginWork(ctx context.Context) (func(), error) {
	if gate, ok := From(ctx).(interface{ BeginWork() (func(), error) }); ok {
		return gate.BeginWork()
	}
	return func() {}, nil
}

func With(ctx context.Context, a Admission) context.Context {
	if a == nil {
		return ctx
	}
	return context.WithValue(ctx, contextKey{}, a)
}
func From(ctx context.Context) Admission { a, _ := ctx.Value(contextKey{}).(Admission); return a }
func Enter(ctx context.Context, r Resource, scope string) (func(), error) {
	if a, ok := ctx.Value(contextKey{}).(Admission); ok {
		return a.Acquire(r, scope)
	}
	return func() {}, nil
}

// Event accepts only fixed stage/outcome codes. Request IDs are digested by
// the sink and never used as metric labels.
type Stage uint8

const (
	Confirm Stage = iota
	PeerReserve
	FinalGate
	Delivery
	Authentication
	RPCRead
	Stages
)

type Outcome uint8

const (
	Started Outcome = iota
	Succeeded
	Failed
	Limited
	Outcomes
)

func Event(ctx context.Context, stage Stage, result Outcome, request string) {
	if ctx == nil {
		return
	}
	if s, ok := From(ctx).(interface{ Record(Stage, Outcome, string) }); ok {
		s.Record(stage, result, request)
	}
}
