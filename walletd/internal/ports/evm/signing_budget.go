package evm

import "context"

// SigningBudget is installed by the confirm HTTP route. It is not applied
// until an authenticated MPC job is ready to sign.
type SigningBudget func() (context.Context, context.CancelFunc)

type signingBudgetKey struct{}

func WithSigningBudget(ctx context.Context, extend SigningBudget) context.Context {
	if ctx == nil || extend == nil {
		return ctx
	}
	return context.WithValue(ctx, signingBudgetKey{}, extend)
}

// UseSigningBudget returns ctx unchanged when this request did not offer an
// extension. Callers that are not an authenticated MPC confirm must not call it.
func UseSigningBudget(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx == nil {
		return ctx, func() {}
	}
	extend, _ := ctx.Value(signingBudgetKey{}).(SigningBudget)
	if extend == nil {
		return ctx, func() {}
	}
	return extend()
}
