// Package testutil provides network helpers shared by client and integration tests.
package testutil

import (
	"bufio"
	"context"
	"errors"
	"net"
	"strings"
)

type DialFunc func(context.Context, string, string) (net.Conn, error)

func (f DialFunc) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return f(ctx, network, address)
}

var ErrUnexpectedNetwork = errors.New("unexpected host network access")

// ReadRequest returns the complete HTTP/1.1 request head, preserving field order.
func ReadRequest(br *bufio.Reader) (string, error) {
	var b strings.Builder
	for b.Len() < 64<<10 {
		s, err := br.ReadString('\n')
		if err != nil {
			return "", err
		}
		b.WriteString(s)
		if s == "\r\n" {
			return b.String(), nil
		}
	}
	return "", errors.New("long request")
}
