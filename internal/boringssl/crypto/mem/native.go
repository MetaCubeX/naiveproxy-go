package mem

import (
	"encoding/binary"
	"runtime"
)

// NativeByteOrder is the host integer representation used in the
// certificate and signature cache keys. Go 1.20 lacks binary.NativeEndian.
func NativeByteOrder() binary.ByteOrder {
	switch runtime.GOARCH {
	case "mips", "mips64", "ppc64", "s390x", "sparc64":
		return binary.BigEndian
	default:
		return binary.LittleEndian
	}
}
