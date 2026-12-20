// Package peer runs optional reference programs for differential tests. Requests
// and replies use little-endian uint32 length prefixes.
package peer

import (
	"bytes"
	"encoding/binary"
	"os"
	"os/exec"
	"testing"
)

func Compare(t *testing.T, variable string, inputs []string, project func(string) []string) {
	t.Helper()
	name := os.Getenv(variable)
	if name == "" {
		t.Skip("set " + variable + " to enable the pinned C++ reference")
	}
	var in bytes.Buffer
	for _, s := range inputs {
		_ = binary.Write(&in, binary.LittleEndian, uint32(len(s)))
		in.WriteString(s)
	}
	cmd := exec.Command(name)
	cmd.Stdin = &in
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	differences := 0
	for i, s := range inputs {
		for j, got := range project(s) {
			if len(out) < 4 {
				t.Fatalf("reference output ended at input %d column %d", i, j)
			}
			n := binary.LittleEndian.Uint32(out)
			out = out[4:]
			if uint64(n) > uint64(len(out)) {
				t.Fatalf("truncated reference string at input %d column %d", i, j)
			}
			ref := string(out[:n])
			out = out[n:]
			if got != ref {
				differences++
				if differences <= 10 {
					t.Errorf("input %d %q column %d = %q, want %q", i, s, j, got, ref)
				}
			}
		}
	}
	if len(out) != 0 || differences != 0 {
		t.Fatalf("%d different fields, %d unconsumed reference bytes, %d inputs", differences, len(out), len(inputs))
	}
	t.Logf("%d inputs match %s", len(inputs), variable)
}
