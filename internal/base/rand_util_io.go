// Go entropy source for base::RandBytes.

package base

import (
	"crypto/rand"
	"io"
)

// The client uses the host random source. Tests may supply a reader to
// replay the same sequence of bytes, including short reads and errors.
func randBytes(source io.Reader, output []byte) error {
	if source == nil {
		source = rand.Reader
	}
	_, err := io.ReadFull(source, output)
	return err
}
