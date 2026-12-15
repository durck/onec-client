package transportpolicy27

import "testing"

func TestClientStateMachinePhaseGuardsAndFailClosed(t *testing.T) {
	if _, err := NewClient(Options{Requested: Level(9), Minimum: None}); err == nil {
		t.Fatal("unsupported policy level accepted")
	}
	if _, err := NewClient(Options{Requested: Encrypted, Minimum: Encrypted, MaxRecordSize: 16}); err == nil {
		t.Fatal("tiny record limit accepted")
	}

	// Wrong phase: DecodeResponse before EncodeRequest must fail closed.
	badClient, err := NewClient(Options{Requested: Encrypted, Minimum: None})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := badClient.DecodeResponse([]byte{0}); err == nil {
		t.Fatal("DecodeResponse succeeded in fresh state")
	}
	if badClient.phase != closed || badClient.private != nil {
		t.Fatalf("failed DecodeResponse did not close and wipe RSA key: phase=%v", badClient.phase)
	}
	if _, err := badClient.EncodeRequest([]byte("x")); err == nil {
		t.Fatal("closed client accepted EncodeRequest")
	}

	c, err := NewClient(Options{Requested: Encrypted, Minimum: None})
	if err != nil {
		t.Fatal(err)
	}
	req1, err := c.EncodeRequest([]byte("hello-initial"))
	if err != nil || len(req1) == 0 {
		t.Fatalf("initial EncodeRequest failed: len=%d err=%v", len(req1), err)
	}
	if c.phase != initialPending {
		t.Fatalf("expected initialPending, got %v", c.phase)
	}
	// Duplicate EncodeRequest while awaiting initial reply must fail closed.
	if _, err := c.EncodeRequest([]byte("second-before-reply")); err == nil {
		t.Fatal("second EncodeRequest before reply accepted")
	}
	if c.phase != closed || c.private != nil {
		t.Fatalf("phase violation did not close client: phase=%v", c.phase)
	}
	c.Close()
	c.Close() // idempotent
}
