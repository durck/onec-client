package ntlmauth

import (
	"bytes"
	"context"
	"testing"
)

func TestCredentialsAndContextStateMachine(t *testing.T) {
	if _, err := NewPassword(Identity{Domain: "", User: "alice"}, []byte("pass")); err == nil {
		t.Fatal("empty domain accepted")
	}
	if _, err := NewHash(Identity{Domain: "CORP", User: "alice"}, []byte{1, 2, 3}); err == nil {
		t.Fatal("short NT hash accepted")
	}
	creds, err := NewPassword(Identity{Domain: "CORP", User: "alice"}, []byte("my-top-pw-123"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains([]byte(creds.String()), []byte("my-top-pw-123")) {
		t.Fatal("Credentials.String leaked password")
	}
	ctx, err := creds.NewContext()
	if err != nil {
		t.Fatal(err)
	}
	name, err := ctx.Name()
	if err != nil || name != `CORP\alice` {
		t.Fatalf("unexpected identity name: %q %v", name, err)
	}
	if _, err := ctx.Mechanism(); err == nil {
		t.Fatal("Mechanism succeeded before completion")
	}
	if _, _, err := ctx.Step("", nil); err == nil {
		t.Fatal("empty target accepted")
	}

	ctx2, err := creds.NewContext()
	if err != nil {
		t.Fatal(err)
	}
	type1, done, err := ctx2.StepContext(context.Background(), "cifs/server.example", nil)
	if err != nil || done || !bytes.HasPrefix(type1, []byte("NTLMSSP\x00\x01\x00\x00\x00")) {
		t.Fatalf("Type 1 negotiation failed: done=%v err=%v", done, err)
	}
	// Changed target or malformed Type 2 must fail closed.
	if _, _, err := ctx2.Step("cifs/other.example", []byte("not-ntlm")); err == nil {
		t.Fatal("changed target accepted")
	}
	if _, _, err := ctx2.Step("cifs/server.example", nil); err == nil {
		t.Fatal("failed context accepted another step")
	}
	var nilCtx *Context
	if err := nilCtx.Close(); err != nil {
		t.Fatal(err)
	}
	if err := creds.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := creds.NewContext(); err == nil {
		t.Fatal("closed credentials created a context")
	}
}
