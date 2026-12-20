//go:build linux

package embedder_support

import "syscall"

func unameMachine() string {
	var info syscall.Utsname
	if syscall.Uname(&info) != nil {
		return ""
	}
	var machine [len(info.Machine)]byte
	for i, c := range info.Machine {
		if c == 0 {
			return string(machine[:i])
		}
		machine[i] = byte(c)
	}
	return string(machine[:])
}
