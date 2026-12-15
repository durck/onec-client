package epfui

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"onec"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestWorkbenchMethodSelection(t *testing.T) {
	node, err := exec.LookPath("node")
	if errors.Is(err, exec.ErrNotFound) {
		t.Skip("Node.js is optional for the workbench script test")
	}
	if err != nil {
		t.Fatal(err)
	}
	if output, err := exec.CommandContext(t.Context(), node, "app_test.cjs").CombinedOutput(); err != nil {
		t.Fatalf("workbench script: %v\n%s", err, output)
	}
}

func TestContextTransportFailureIsNotAnInputError(t *testing.T) {
	s, err := New(Options{
		Origin: "http://127.0.0.1:43210", Timeout: time.Second,
		Model: Model{
			Methods: []onec.FormMethodInfo{{Name: "Echo", Exported: true, Context: "server", Kind: "function"}},
			Context: &onec.FormContextState{Revision: 1, Usable: true},
		},
		Call: func(context.Context, string, ...onec.Value) (onec.Value, error) {
			t.Fatal("wrong callback")
			return onec.Value{}, nil
		},
		CallContext: func(context.Context, string, uint64, []onec.FormParameter, ...onec.Value) (onec.FormContextResult, error) {
			return onec.FormContextResult{State: onec.FormContextState{Revision: 1}}, errors.New("connection failed")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, s.URL()+"api/context-call", strings.NewReader(`{"method":"Echo","revision":1}`))
	rec := httptest.NewRecorder()
	s.contextCall(rec, req)
	var result struct {
		State     onec.FormContextState
		Submitted *bool
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil || rec.Code != http.StatusBadGateway ||
		result.Submitted == nil || *result.Submitted || result.State.Usable || result.State.Revision != 1 {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestServerCallValidatesParameterCountWithoutLockingSession(t *testing.T) {
	called := 0
	s, err := New(Options{
		Origin:  "http://127.0.0.1:43210",
		Timeout: 5 * time.Second,
		Model: Model{
			Methods: []onec.FormMethodInfo{
				{Name: "Echo", Exported: true, Context: "no-context", Kind: "function", ParameterCount: 1},
			},
		},
		Call: func(_ context.Context, name string, args ...onec.Value) (onec.Value, error) {
			called++
			return onec.StringValue("ok:" + name), nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	post := func(path, body string, headers map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, s.URL()+path, strings.NewReader(body))
		req.Host = "127.0.0.1:43210"
		req.Header.Set("Origin", "http://127.0.0.1:43210")
		req.Header.Set("X-EPF-Request", "1")
		req.Header.Set("Content-Type", "application/json")
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		return rec
	}

	// Cross-origin POST must be rejected with 403.
	rec := post("api/call", `{"method":"Echo","arguments":["hi"]}`, map[string]string{"Origin": "https://evil.invalid"})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-origin request returned %d, want 403", rec.Code)
	}

	// Wrong argument count must return 400 with submitted=false without invoking Call or incrementing Unconfirmed.
	rec = post("api/call", `{"method":"Echo","arguments":[]}`, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("wrong arg count returned %d: %s", rec.Code, rec.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil || payload["submitted"] != false {
		t.Fatalf("expected submitted=false payload, got %s", rec.Body.String())
	}
	if called != 0 || s.Stats().Unconfirmed != 0 {
		t.Fatalf("invalid arg count invoked 1C or poisoned stats: called=%d stats=%+v", called, s.Stats())
	}

	// Correct argument count succeeds cleanly.
	rec = post("api/call", `{"method":"Echo","arguments":["hello"]}`, nil)
	if rec.Code != http.StatusOK || called != 1 || s.Stats().Confirmed != 1 {
		t.Fatalf("valid call failed: code=%d called=%d stats=%+v body=%s", rec.Code, called, s.Stats(), rec.Body.String())
	}

	// Close marks server closing and rejects further requests with 410.
	if err := s.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	rec = post("api/call", `{"method":"Echo","arguments":["after-close"]}`, nil)
	if rec.Code != http.StatusGone || !bytes.Contains(rec.Body.Bytes(), []byte(`"submitted":false`)) {
		t.Fatalf("closed server returned %d: %s", rec.Code, rec.Body.String())
	}
}
