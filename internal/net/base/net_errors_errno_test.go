//go:build unix || windows || wasm

package base

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"syscall"
	"testing"
)

func TestMapSystemError(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want NetError
	}{
		{nil, OK},
		{syscall.Errno(0), OK},
		{context.Canceled, ERR_ABORTED},
		{context.DeadlineExceeded, ERR_TIMED_OUT},
		{net.ErrClosed, ERR_ABORTED},
		{io.ErrUnexpectedEOF, ERR_CONNECTION_CLOSED},
		{io.ErrClosedPipe, ERR_CONNECTION_RESET},
		{os.ErrDeadlineExceeded, ERR_TIMED_OUT},
		{fmt.Errorf("cached: %w", ERR_CERT_DATE_INVALID), ERR_CERT_DATE_INVALID},
		{errors.New("host error"), ERR_FAILED},
	} {
		if got := MapSystemError(tc.err); got != tc.want {
			t.Errorf("MapSystemError(%v)=%v, want %v", tc.err, got, tc.want)
		}
	}
}

func TestMapSocketErrno(t *testing.T) {
	for _, tc := range []struct {
		posix, win syscall.Errno
		want       NetError
	}{
		{syscall.EAGAIN, 10035, ERR_IO_PENDING},
		{syscall.EAGAIN, 997, ERR_IO_PENDING},
		{syscall.EACCES, 10013, ERR_ACCESS_DENIED},
		{syscall.ENETDOWN, 10050, ERR_INTERNET_DISCONNECTED},
		{syscall.ETIMEDOUT, 10060, ERR_TIMED_OUT},
		{syscall.ECONNRESET, 10054, ERR_CONNECTION_RESET},
		{syscall.ENETRESET, 10052, ERR_CONNECTION_RESET},
		{syscall.EPIPE, 109, ERR_CONNECTION_RESET},
		{syscall.ECONNABORTED, 10053, ERR_CONNECTION_ABORTED},
		{syscall.ECONNREFUSED, 10061, ERR_CONNECTION_REFUSED},
		{syscall.EISCONN, 10056, ERR_SOCKET_IS_CONNECTED},
		{syscall.EHOSTUNREACH, 10065, ERR_ADDRESS_UNREACHABLE},
		{syscall.ENETUNREACH, 10051, ERR_ADDRESS_UNREACHABLE},
		{syscall.EAFNOSUPPORT, 10047, ERR_ADDRESS_UNREACHABLE},
		{syscall.EADDRNOTAVAIL, 10049, ERR_ADDRESS_INVALID},
		{syscall.EMSGSIZE, 10040, ERR_MSG_TOO_BIG},
		{syscall.ENOTCONN, 10057, ERR_SOCKET_NOT_CONNECTED},
		{syscall.EINVAL, 10022, ERR_INVALID_ARGUMENT},
		{syscall.EADDRINUSE, 10048, ERR_ADDRESS_IN_USE},
		{syscall.ENOBUFS, 10055, ERR_NO_BUFFER_SPACE},
		{syscall.ENOMEM, 8, ERR_OUT_OF_MEMORY},
		{syscall.EBADF, 6, ERR_INVALID_HANDLE},
		{syscall.ENOSPC, 112, ERR_FILE_NO_SPACE},
		{syscall.ENOENT, 2, ERR_FILE_NOT_FOUND},
		{syscall.ENOPROTOOPT, 120, ERR_NOT_IMPLEMENTED},
	} {
		if got := mapSystemErrorPosix(tc.posix); got != tc.want {
			t.Errorf("POSIX %v=%v want %v", tc.posix, got, tc.want)
		}
		if got := mapSystemErrorWin(tc.win); got != tc.want {
			t.Errorf("Windows %d=%v want %v", tc.win, got, tc.want)
		}
		for _, code := range []syscall.Errno{tc.posix, tc.win} {
			if runtime.GOOS != "windows" && code == tc.win {
				continue
			}
			op := &net.OpError{Op: "write", Net: "udp", Err: os.NewSyscallError("send", code)}
			if got := MapSystemError(op); got != tc.want {
				t.Errorf("MapSystemError(%v)=%v want %v", op, got, tc.want)
			}
		}
	}
}

func TestMapOptionalPosixErrno(t *testing.T) {
	for _, tc := range []struct {
		errno syscall.Errno
		want  NetError
	}{
		{optionalErrno.wouldBlock, ERR_IO_PENDING},
		{optionalErrno.hostDown, ERR_ADDRESS_UNREACHABLE},
		{optionalErrno.textBusy, ERR_ACCESS_DENIED},
		{optionalErrno.users, ERR_INSUFFICIENT_RESOURCES},
	} {
		if tc.errno == 0 {
			continue
		}
		if got := mapSystemErrorPosix(tc.errno); got != tc.want {
			t.Errorf("POSIX %v=%v want %v", tc.errno, got, tc.want)
		}
	}
}
