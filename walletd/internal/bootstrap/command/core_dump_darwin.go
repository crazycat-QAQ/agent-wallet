package command

import "golang.org/x/sys/unix"

func disableProcessCoreDumps() error {
	return unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{})
}
