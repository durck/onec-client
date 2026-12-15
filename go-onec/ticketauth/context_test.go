package ticketauth

import "testing"

func TestNilContextGuards(t *testing.T) {
	var c *Context
	if _, err := c.Name(); err == nil {
		t.Fatal("nil Name succeeded")
	}
	if _, err := c.Mechanism(); err == nil {
		t.Fatal("nil Mechanism succeeded")
	}
	if err := c.Close(); err != nil {
		t.Fatalf("nil Close returned error: %v", err)
	}
}
