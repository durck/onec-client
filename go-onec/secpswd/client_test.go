package secpswd

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"testing"
)

func TestClientStateMachineValidationAndFailClosed(t *testing.T) {
	if _, err := NewClient(Version(99), nil); err == nil {
		t.Fatal("unsupported version accepted")
	}
	for _, version := range []Version{V1, V2, V3} {
		t.Run(fmt.Sprintf("v%d", version), func(t *testing.T) {
			c, err := NewClient(version, &Options{Random: bytes.NewReader(bytes.Repeat([]byte{0x42}, 4096)), MaxAge: -1})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if c.State() != New {
				t.Fatalf("initial state = %v, want New", c.State())
			}
			if _, err := c.Receive("invalid"); err == nil {
				t.Fatal("Receive succeeded before Start")
			}
			if _, err := c.Start("bad\xffuser", "pass"); err == nil {
				t.Fatal("invalid UTF-8 username accepted")
			}

			c2, err := NewClient(version, &Options{Random: bytes.NewReader(bytes.Repeat([]byte{0x55}, 4096)), MaxAge: -1})
			if err != nil {
				t.Fatal(err)
			}
			c1, err := c2.Start("alice", "my-password")
			if err != nil || c1 == "" || c2.State() != WaitS2 {
				t.Fatalf("Start failed: state=%v err=%v", c2.State(), err)
			}
			if _, err := c2.Start("alice", "my-password"); err == nil {
				t.Fatal("second Start accepted")
			}
			// Malformed S2 transitions client to Failed and prevents reuse.
			if _, err := c2.Receive(base64.StdEncoding.EncodeToString([]byte("short"))); err == nil || c2.State() != Failed {
				t.Fatalf("malformed S2 did not fail closed: state=%v err=%v", c2.State(), err)
			}
			if _, err := c2.Receive("c3Vj"); err == nil {
				t.Fatal("Failed client accepted further Receive")
			}
			c2.Close()
			c2.Close()
			if c2.State() != Closed {
				t.Fatalf("closed state = %v, want Closed", c2.State())
			}
		})
	}
}
