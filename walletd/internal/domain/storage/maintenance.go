package storage

// BackupID identifies a newly generated local snapshot. It is not a path and
// does not authorize restoration or activation of wallets from that snapshot.
type BackupID string
