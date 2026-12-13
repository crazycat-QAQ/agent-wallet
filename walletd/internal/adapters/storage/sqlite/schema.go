package sqlite

// Fixed-width UTC nanoseconds keep TEXT ordering consistent with chronological
// ordering. Used by business tables; migration applied_at remains RFC3339Nano.
const businessTimeLayout = "2006-01-02T15:04:05.000000000Z"
