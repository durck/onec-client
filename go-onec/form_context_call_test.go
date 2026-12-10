package onec

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"onec/wire"
	"reflect"
	"testing"
	"time"
)

// Serve one synthetic reply per write without opening a socket or authenticating.
type formContextReplyConn struct {
	net.Conn
	read    bytes.Buffer
	replies [][]byte
}

func (c *formContextReplyConn) Read(p []byte) (int, error) { return c.read.Read(p) }
func (c *formContextReplyConn) Write(p []byte) (int, error) {
	if len(c.replies) == 0 {
		return 0, fmt.Errorf("unexpected additional request")
	}
	c.read.Write(c.replies[0])
	c.replies = c.replies[1:]
	return len(p), nil
}
func (*formContextReplyConn) SetDeadline(time.Time) error { return nil }

func formContextTestReply(t *testing.T, status int, body string) []byte {
	t.Helper()
	pdu := []byte(fmt.Sprintf("HTTP/1.1 %d Result\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", status, len(body), body))
	file, err := wire.HTTPFile(pdu)
	if err != nil {
		t.Fatal(err)
	}
	rpc, err := wire.Pack([]any{1, 0, 1, file, 3, 0, 2, wire.SecurityBlob(nil), 2, []any{"B", 1}, 0})
	if err != nil {
		t.Fatal(err)
	}
	return wire.EncodeRecord(append(rpc, 3))
}

func TestCallWithContextExceptionRecoveryValues(t *testing.T) {
	for _, tc := range []struct {
		name          string
		properties    string
		wantValues    []any
		wantRecovered bool
	}{
		{"sparse retains submitted field", `{"fields":"1","v":["server change"]}`, []any{"submitted", "server change"}, true},
		{"sparse overrides submitted field", `{"fields":"0","v":["server correction"]}`, []any{"server correction", "before"}, true},
		{"full snapshot overrides submitted fields", `{"v":["server correction","server change"]}`, []any{"server correction", "server change"}, true},
		{"invalid recovery retires without publishing edits", `{"fields":"2","v":["invalid"]}`, []any{"before", "before"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn := &formContextReplyConn{replies: [][]byte{
				formContextTestReply(t, 500, `{"exception":{"clsid":"F08D92F8-9EB2-4E19-9DD9-977D907CEC2D"}}`),
				formContextTestReply(t, 200, `{"response":{"props":`+tc.properties+`}}`),
			}}
			decoder, err := wire.NewDecoder(1024 * 1024)
			if err != nil {
				t.Fatal(err)
			}
			c := &Client{
				connection:    &connection{conn: conn, decoder: decoder, sync: true, cfg: Config{Timeout: time.Second}},
				authenticated: true, httpComplete: true, session: &sessionHeader{raw: "synthetic-session"},
			}
			state := &formContext{
				usable: true, revision: 1, remoteKey: "synthetic-form", query: map[string]any{},
				fields: []contextField{{name: "Input"}, {name: "Result"}},
				values: []any{"before", "before"}, writable: map[string]bool{"INPUT": true},
				methods: []FormMethodInfo{{Name: "FailAfterChange", Context: "server", Kind: "function", Exported: true}},
			}
			form := Form{owner: c, id: "form", fid: "form-id", state: &formState{context: state}}
			result, err := c.CallWithContext(context.Background(), form, "FailAfterChange", 1,
				[]FormParameter{{Name: "Input", Value: StringValue("submitted")}})
			if err == nil || !result.Submitted || result.Recovered != tc.wantRecovered || result.State.Usable != tc.wantRecovered {
				t.Fatalf("unexpected exception outcome: result=%+v err=%v", result, err)
			}
			wantRevision := uint64(1)
			if tc.wantRecovered {
				wantRevision++
			}
			if result.State.Revision != wantRevision || len(conn.replies) != 0 {
				t.Fatalf("unexpected recovery revision or request count: revision=%d remaining=%d", result.State.Revision, len(conn.replies))
			}
			if !reflect.DeepEqual(state.values, tc.wantValues) {
				t.Fatalf("recovered values = %v, want %v", state.values, tc.wantValues)
			}
		})
	}
}
