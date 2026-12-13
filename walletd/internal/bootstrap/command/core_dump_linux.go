package command

import "golang.org/x/sys/unix"

func disableProcessCoreDumps() error {
	// A piped Linux core_pattern can ignore RLIMIT_CORE. Disable dumps for
	// the process itself as well, before opening any instance or secret.
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return err
	}
	return unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{})
}
