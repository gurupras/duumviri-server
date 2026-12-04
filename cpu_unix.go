//go:build !windows

package main

import "syscall"

func cpuMillis() uint32 {
	var usage syscall.Rusage
	if syscall.Getrusage(syscall.RUSAGE_SELF, &usage) != nil {
		return 0
	}
	return uint32((usage.Utime.Nano() + usage.Stime.Nano()) / 1e6)
}
