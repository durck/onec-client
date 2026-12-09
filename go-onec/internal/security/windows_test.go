//go:build windows

package security

import "testing"

func TestSSPIContextFlagsExcludeDelegation(t *testing.T) {
	const iscReqDelegate = 0x01
	if sspiContextFlags&iscReqDelegate != 0 {
		t.Fatalf("SSPI flags must not request delegation: 0x%x", sspiContextFlags)
	}
}

func TestSSPIInvalidStateClosesWithoutNegotiating(t *testing.T) {
	for _, tc := range []struct {
		name, target         string
		input                []byte
		started, established bool
	}{
		{"empty target", "", nil, false, false},
		{"initial input", "fixture/server", []byte("token"), false, false},
		{"changed target", "fixture/changed", nil, true, false},
		{"already established", "fixture/server", nil, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &context{started: tc.started, established: tc.established, target: "fixture/server"}
			out, done, err := c.Step(tc.target, tc.input)
			if err == nil || len(out) != 0 || done || !c.closed {
				t.Fatalf("invalid input did not fail closed: out=%v done=%v err=%v closed=%v", out, done, err, c.closed)
			}
			if _, err := c.Name(); err == nil {
				t.Fatal("closed context returned name")
			}
			if _, err := c.Mechanism(); err == nil {
				t.Fatal("closed context returned mechanism")
			}
			if err := c.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}
