package onec

import (
	"context"
	"errors"
	"onec/internal/transportpolicy27"
	"onec/wire"
	"strings"
	"testing"
	"time"
)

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
