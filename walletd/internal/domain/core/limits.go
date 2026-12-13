package core

// Resource limits are installation settings. They do not modify wallet policy.
type ResourceBudget struct {
	Rate   int `json:"per_second"`
	Burst  int `json:"burst"`
	Active int `json:"in_flight"`
}

func (b ResourceBudget) Valid() bool {
	return b.Rate >= 1 && b.Rate <= 10000 && b.Burst >= 1 && b.Burst <= 10000 && b.Active >= 1 && b.Active <= 128
}
