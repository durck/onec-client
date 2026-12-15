package onec

import (
	"context"
	"errors"
	"io"
	"onec/internal/transportpolicy27"
	"onec/wire"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Cancel at the second preflight check, after a request has been encoded
// but before the connection has started a round. No timers or sockets.
type cancelAfterEncoding struct {
	context.Context
	cancel context.CancelFunc
	checks atomic.Int32
}

func (c *cancelAfterEncoding) Err() error {
	if c.checks.Add(1) == 2 {
		c.cancel()
	}
	return c.Context.Err()
}

func cancelDuringRequest(t *testing.T) context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	return &cancelAfterEncoding{Context: ctx, cancel: cancel}
}

func TestCanceledFirstRequestPreservesFraming(t *testing.T) {
	c := &Client{connection: &connection{sync: true, counter: 1007, conn: &formContextReplyConn{}}}
	if _, err := c.Users(cancelDuringRequest(t)); !errors.Is(err, context.Canceled) {
		t.Fatalf("Users error = %v", err)
	}
	if c.connection.counter != 1007 || c.httpStarted || c.connection.rounds != 0 || c.usable() != nil {
		t.Fatalf("unsent first request changed RPC state: counter=%d started=%v rounds=%d sync=%v",
			c.connection.counter, c.httpStarted, c.connection.rounds, c.connection.sync)
	}
}

type cancelPayload struct{ cancel context.CancelFunc }

func (p cancelPayload) MarshalJSON() ([]byte, error) {
	p.cancel()
	return []byte("{}"), nil
}

func TestUnsentApplicationRequestsPreserveSequenceAndForm(t *testing.T) {
	decoder, err := wire.NewDecoder(1024 * 1024)
	if err != nil {
		t.Fatal(err)
	}
	conn := &formContextReplyConn{replies: [][]byte{formContextTestReply(t, 204, "")}}
	c := &Client{
		connection:    &connection{conn: conn, decoder: decoder, sync: true, cfg: Config{Timeout: time.Second}},
		authenticated: true, httpComplete: true, session: &sessionHeader{raw: "synthetic-session"}, lastSync: 7,
	}
	for _, command := range []string{"json", "context"} {
		ctx, cancel := context.WithCancel(context.Background())
		var err error
		if command == "json" {
			_, err = c.jsonRequest(ctx, "/e1cib/logForm?cmd=test", cancelPayload{cancel})
		} else {
			_, _, _, err = c.contextRequest(ctx, "call", cancelPayload{cancel})
		}
		cancel()
		if !errors.Is(err, context.Canceled) || c.lastSync != 7 || c.connection.sent != 0 {
			t.Errorf("%s canceled while encoding: err=%v sync=%d sent=%d", command, err, c.lastSync, c.connection.sent)
		}
	}
	form := Form{owner: c, id: "form", fid: "form-id", state: &formState{}}
	if err := c.CloseForm(cancelDuringRequest(t), form); !errors.Is(err, context.Canceled) || form.state.closeAttempted || c.lastSync != 7 {
		t.Errorf("unsent close: err=%v attempted=%v sync=%d", err, form.state.closeAttempted, c.lastSync)
	}
	if err := c.CloseForm(context.Background(), form); err != nil || c.lastSync != 8 || c.connection.rounds != 1 || len(conn.replies) != 0 {
		t.Fatalf("fresh close: err=%v sync=%d rounds=%d", err, c.lastSync, c.connection.rounds)
	}
}

type failedFormWrite struct {
	formContextReplyConn
	written int
}

func (c *failedFormWrite) Write([]byte) (int, error) { return c.written, io.ErrClosedPipe }

func TestFormTransportFailureRetiresContextEvenWithoutSubmission(t *testing.T) {
	for _, written := range []int{0, 3} {
		c := &Client{
			connection:    &connection{conn: &failedFormWrite{written: written}, sync: true, cfg: Config{Timeout: time.Second}},
			authenticated: true, httpComplete: true, session: &sessionHeader{raw: "synthetic-session"},
		}
		state := &formContext{usable: true, revision: 1, remoteKey: "form",
			methods: []FormMethodInfo{{Name: "Echo", Context: "server", Kind: "function", Exported: true}}}
		form := Form{owner: c, id: "form", fid: "form-id", state: &formState{context: state}}
		res, err := c.CallWithContext(context.Background(), form, "Echo", 1, nil)
		var wantSequence uint32
		if written > 0 {
			wantSequence = 1
		}
		if c.lastSync != wantSequence || c.connection.counter != wantSequence || c.httpStarted != (written > 0) {
			t.Errorf("wrote %d bytes: sync=%d rpc=%d started=%t", written, c.lastSync, c.connection.counter, c.httpStarted)
		}
		if !errors.Is(err, io.ErrClosedPipe) || res.Submitted != (written > 0) || res.State.Usable || state.usable {
			t.Errorf("wrote %d bytes: err=%v submitted=%v usable=%v", written, err, res.Submitted, res.State.Usable)
		}
	}
}

func TestConnectionExchangePreCanceledContextPreservesSyncAndPolicy(t *testing.T) {
	policy, err := transportpolicy27.NewClient(transportpolicy27.Options{Requested: transportpolicy27.Encrypted, Minimum: transportpolicy27.None})
	if err != nil {
		t.Fatal(err)
	}
	defer policy.Close()
	decoder, err := wire.NewDecoder(1024 * 1024)
	if err != nil {
		t.Fatal(err)
	}
	conn := &formContextReplyConn{}
	c := &connection{conn: conn, decoder: decoder, policy: policy, sync: true, cfg: Config{Timeout: time.Second}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := c.exchange(ctx, []byte("payload")); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if !c.sync || c.rounds != 0 || c.sent != 0 {
		t.Fatalf("pre-canceled exchange poisoned connection: sync=%v rounds=%d sent=%d", c.sync, c.rounds, c.sent)
	}
	if _, err := policy.EncodeRequest([]byte("probe")); err != nil {
		t.Fatalf("pre-canceled exchange closed transport policy: %v", err)
	}
}

type noopSecurity struct{}

func (noopSecurity) Name() (string, error)                     { return "ANONYMOUS LOGON", nil }
func (noopSecurity) Step(string, []byte) ([]byte, bool, error) { return nil, true, nil }
func (noopSecurity) Close() error                              { return nil }

func TestClientFailedInnerSSPIBlocksBeforeSending(t *testing.T) {
	decoder, err := wire.NewDecoder(1024 * 1024)
	if err != nil {
		t.Fatal(err)
	}
	conn := &formContextReplyConn{} // fails test if Write is ever called
	c := &Client{
		connection:   &connection{conn: conn, decoder: decoder, sync: true, cfg: Config{Timeout: time.Second}},
		inner:        noopSecurity{},
		httpComplete: false,
	}
	if _, err := c.AuthenticationSettings(context.Background()); err == nil {
		t.Fatal("AuthenticationSettings succeeded on failed inner SSPI")
	}
	if err := c.Login(context.Background(), Credentials{Method: LegacyAuth, Username: "u", Password: "p"}); err == nil {
		t.Fatal("Login succeeded on failed inner SSPI")
	}
	if c.connection.sent != 0 || c.connection.rounds != 0 || c.attempted {
		t.Fatalf("failed inner SSPI transmitted bytes or mutated state: sent=%d rounds=%d attempted=%v", c.connection.sent, c.connection.rounds, c.attempted)
	}
}

func TestClientLocalValidationPreservesStateAndSyncCounter(t *testing.T) {
	decoder, err := wire.NewDecoder(1024 * 1024)
	if err != nil {
		t.Fatal(err)
	}
	conn := &formContextReplyConn{}
	c := &Client{
		connection:    &connection{conn: conn, decoder: decoder, sync: true, cfg: Config{Timeout: time.Second}},
		authenticated: false,
		httpComplete:  true,
	}
	if err := c.Login(context.Background(), Credentials{Method: LegacyAuth, Username: "", Password: "x"}); err == nil {
		t.Fatal("empty username accepted")
	}
	if c.attempted {
		t.Fatal("locally invalid login locked c.attempted")
	}
	if err := c.Login(context.Background(), Credentials{Method: PasswordV3, Username: "bad\xffuser", Password: "x"}); err == nil {
		t.Fatal("invalid UTF-8 PasswordV3 username accepted")
	}
	if c.attempted {
		t.Fatal("locally invalid PasswordV3 login locked c.attempted")
	}

	c.authenticated = true
	c.session = &sessionHeader{raw: "synthetic-session"}
	c.lastSync = 7
	oversized := strings.Repeat("a", wire.MaxFile+1)
	if _, err := c.jsonRequest(context.Background(), "/e1cib/logForm?cmd=test", map[string]any{"x": oversized}); err == nil {
		t.Fatal("oversized local PDU accepted")
	}
	if c.lastSync != 7 {
		t.Fatalf("oversized local PDU advanced lastSync to %d", c.lastSync)
	}

	// 40,000 4-byte emoji = 40,000 runes but 80,000 UTF-16 code units (> MaxFormStringUnits).
	emoji := strings.Repeat("\U0001F600", 40000)
	if _, err := encodeFormValue(StringValue(emoji)); err == nil {
		t.Fatal("encodeFormValue accepted string exceeding MaxFormStringUnits UTF-16 code units")
	}
}

func TestCallWithContextPreservesErrorsAndSubmittedFlag(t *testing.T) {
	decoder, err := wire.NewDecoder(1024 * 1024)
	if err != nil {
		t.Fatal(err)
	}
	conn := &formContextReplyConn{replies: [][]byte{
		formContextTestReply(t, 503, `{"message":"busy"}`),
	}}
	c := &Client{
		connection:    &connection{conn: conn, decoder: decoder, sync: true, cfg: Config{Timeout: time.Second}},
		authenticated: true, httpComplete: true, session: &sessionHeader{raw: "synthetic-session"},
	}
	state := &formContext{
		usable: true, revision: 1, remoteKey: "synthetic-form", query: map[string]any{},
		methods: []FormMethodInfo{{Name: "DoWork", Context: "server", Kind: "function", Exported: true}},
	}
	form := Form{owner: c, id: "form", fid: "form-id", state: &formState{context: state}}

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	res, err := c.CallWithContext(canceled, form, "DoWork", 1, nil)
	if !errors.Is(err, context.Canceled) || res.Submitted || !state.usable {
		t.Fatalf("pre-canceled call misclassified: res=%+v err=%v usable=%v", res, err, state.usable)
	}

	res, err = c.CallWithContext(context.Background(), form, "DoWork", 1, nil)
	var statusErr *StatusError
	if !errors.As(err, &statusErr) || statusErr.Status != 503 || !res.Submitted || state.usable {
		t.Fatalf("status error not preserved or context not retired: res=%+v err=%v usable=%v", res, err, state.usable)
	}
}

func TestAdminClientNilCloseAndCanceledAuthPreservesStats(t *testing.T) {
	var nilAdmin *AdminClient
	if err := nilAdmin.Close(); err != nil {
		t.Fatalf("nil AdminClient.Close returned error: %v", err)
	}
	clusterID := "11111111-2222-3333-4444-555555555555"
	a := &AdminClient{
		stats: AdminStats{AgentAuthenticated: true, AuthenticatedClusters: []string{clusterID}},
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := a.AuthenticateAgent(canceled, AdminCredentials{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if !a.stats.AgentAuthenticated {
		t.Fatal("canceled AuthenticateAgent cleared cached AgentAuthenticated")
	}
	if err := a.AuthenticateCluster(canceled, clusterID, AdminCredentials{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if len(a.stats.AuthenticatedClusters) != 1 || a.stats.AuthenticatedClusters[0] != clusterID {
		t.Fatalf("canceled AuthenticateCluster cleared cached cluster: %v", a.stats.AuthenticatedClusters)
	}
}
