package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"onec"
	"onec/wire"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestUsernamePromptDistinguishesCancellationFromTimeout(t *testing.T) {
	o := commandOptions{auth: "legacy", timeout: time.Second}
	for _, cause := range []error{context.Canceled, context.DeadlineExceeded} {
		cfg := onec.Config{Infobase: "demo", SecurityFactory: func() (onec.SecurityContext, error) {
			return nil, cause // Stop before any dial.
		}}
		var diag bytes.Buffer
		input := strings.NewReader("manual\n")
		user, err := o.promptUsername(cfg, bufio.NewReader(input), &diag)
		if cause == context.Canceled {
			if !errors.Is(err, context.Canceled) || user != "" || input.Len() == 0 || diag.Len() != 0 {
				t.Fatalf("interrupted selection prompted for input: err=%v diag=%q", err, diag.String())
			}
		} else if err != nil || user != "manual" {
			t.Fatalf("timeout prevented manual selection: user=%q err=%v", user, err)
		}
	}
}

func TestChecklistAdminCleanupErrorNotDoubleCounted(t *testing.T) {
	o, d := checklistTestOptions(), checklistTestDeps()
	d.admin = func(context.Context, onec.AdminConfig, onec.AdminRequest) (onec.AdminResult, error) {
		stats := cleanChecklistAdmin()
		stats.Connections = []string{"192.0.2.1:1540"}
		stats.AgentAuthenticated = true
		stats.ContextReleased = false // Cleanup unconfirmed on an accepted credential.
		return onec.AdminResult{Stats: stats, Data: []onec.AdminUser{}}, nil
	}
	s := checklistRun{ctx: context.Background(), o: o, d: d, r: newChecklistReport(o)}
	_, accepted := s.adminCredential(checklistResult{Target: "lab.test", ResolvedIP: "192.0.2.1"}, onec.AdminRequest{Operation: "agent-admins", AgentAuth: &onec.AdminCredentials{}}, "agent_empty_default")
	if !accepted || s.r.Summary.Findings != 1 || s.r.Summary.Errors != 1 {
		t.Fatalf("expected 1 finding and 1 error (not double-counted), got %+v", s.r.Summary)
	}
}

func TestAdminRedactionPreservesNestedProtocolKeys(t *testing.T) {
	var out bytes.Buffer
	report := map[string]any{
		"mode":    "apply",
		"success": true,
		"stats": map[string]any{
			"agent_authenticated": true,
			"detail":              "secret a value",
		},
	}
	if err := writeAdminReport(&out, report, []string{"a"}); err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(out.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	stats, ok := decoded["stats"].(map[string]any)
	if !ok {
		t.Fatalf("missing stats object: %s", out.String())
	}
	if _, exists := stats["agent_authenticated"]; !exists {
		t.Fatalf("short password corrupted nested JSON key: %s", out.String())
	}
}

func TestWizardCommandQuotesCommaForPowerShell(t *testing.T) {
	cmd := wizardCommand([]string{"ports", "scan", "--host", "127.0.0.1", "--ports", "1540,1541", "--execute"}, "windows")
	if !strings.Contains(cmd, `'1540,1541'`) {
		t.Fatalf("comma-separated ports were not quoted for PowerShell: %s", cmd)
	}
}

func TestHelpHelpAndCompletionPositionalFlagBoundary(t *testing.T) {
	var out, diag bytes.Buffer
	if err := run([]string{"help", "help"}, &out, &diag); err != nil {
		t.Fatalf("onec help help failed: %v", err)
	}
	if !strings.Contains(out.String(), "Usage:") && !strings.Contains(out.String(), "onec") {
		t.Fatalf("onec help help produced empty output: %q", out.String())
	}
	// Bare positional word "auth" (without leading "-") must not be treated as --auth.
	suggestions := completionCandidates([]string{"checklist", "auth"}, "")
	for _, item := range suggestions {
		if item == "legacy" {
			t.Fatalf("bare positional word matched --auth flag: %v", suggestions)
		}
	}
}

type auditBatchSession struct {
	closeErr error
}

func (s *auditBatchSession) Login(context.Context, onec.Credentials) error { return nil }
func (s *auditBatchSession) Close() error                                  { return s.closeErr }
func (s *auditBatchSession) Stats() onec.Stats {
	return onec.Stats{Authenticated: true, LogoutConfirmed: false, ContextReleased: true, SecurityClosed: true, Closed: true}
}

func TestLoginPoolAcceptedWithCleanupErrorPreservesAccounting(t *testing.T) {
	dial := func(context.Context, onec.Config) (batchSession, error) {
		return &auditBatchSession{closeErr: errors.New("cleanup boom")}, nil
	}
	input := batchInputs{mode: "paired", users: []string{"user1"}, passwords: []string{"pass1"}}
	s, err := executeLoginBatch(context.Background(), onec.Config{Timeout: time.Second}, onec.LegacyAuth, input, 0,
		func(batchAttempt) error { return nil }, dial, batchExecutionOptions{workers: 1})
	if err == nil || s.Accepted != 1 || s.CleanupErrors != 1 || s.Errors != 0 || s.Started != 1 {
		t.Fatalf("unexpected accounting on accepted+cleanup_failed: %+v err=%v", s, err)
	}
}

func TestPasswordStdin4096WithNewlineAndMultilineRejection(t *testing.T) {
	dir := t.TempDir()
	okPath := filepath.Join(dir, "ok.txt")
	okSecret := strings.Repeat("p", 4096)
	if err := os.WriteFile(okPath, []byte(okSecret+"\r\n"), 0600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(okPath)
	if err != nil {
		t.Fatal(err)
	}
	got, err := readWebPassword(f, &bytes.Buffer{}, true)
	f.Close()
	if err != nil || got != okSecret {
		t.Fatalf("4096-byte password with CRLF rejected: len=%d err=%v", len(got), err)
	}

	badPath := filepath.Join(dir, "multi.txt")
	if err := os.WriteFile(badPath, []byte("line1\nline2\n"), 0600); err != nil {
		t.Fatal(err)
	}
	f, err = os.Open(badPath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = readWebPassword(f, &bytes.Buffer{}, true)
	f.Close()
	if err == nil {
		t.Fatal("multiline --password-stdin was accepted")
	}
}

func TestCommonValidationErrorsExitCode2(t *testing.T) {
	err := run([]string{"login", "--manager", "127.0.0.1:1541", "--database", "demo", "--auth", "bogus"}, &bytes.Buffer{}, &bytes.Buffer{})
	if err == nil || commandExitCode(err) != 2 {
		t.Fatalf("expected usage exit code 2, got err=%v code=%d", err, commandExitCode(err))
	}
	err = run([]string{"login", "--worker", "127.0.0.1:1560", "--output", "json"}, &bytes.Buffer{}, &bytes.Buffer{})
	if err == nil || commandExitCode(err) != 2 || !strings.Contains(err.Error(), "must precede the command") {
		t.Fatalf("misplaced global option did not give placement hint: err=%v", err)
	}
}

func TestSubcommandValidationErrorsExitCode2(t *testing.T) {
	cases := [][]string{
		{"ports", "check", "--host", "127.0.0.1", "--port", "0"},
		{"ports", "scan", "--host", "127.0.0.1", "--ports", "bad"},
		{"infobases", "--timeout", "0s"},
		{"admin", "clusters", "--timeout", "0s"},
		{"admin", "set", "--cluster", "11111111-2222-3333-4444-555555555555", "--setting", "security-level", "--value", "bad"},
		{"auth-check", "--methods", "bogus"},
		{"login-batch", "--mode", "bogus"},
		{"epf", "methods"},
		{"epf", "run", "--file", "a.epf"},
		{"epf", "ui", "--session-timeout", "0s"},
		{"inspect"},
		{"inspect", "--format", "xml", "file.bin"},
		{"checklist", "host.example", "help"},
	}
	for _, args := range cases {
		var out, diag bytes.Buffer
		err := run(args, &out, &diag)
		if err == nil || commandExitCode(err) != 2 {
			t.Fatalf("args=%v expected exit code 2, got err=%v code=%d", args, err, commandExitCode(err))
		}
	}
}

func TestChecklistUnauthAdminRefusalDoesNotPoisonCompleted(t *testing.T) {
	o, d := checklistTestOptions(), checklistTestDeps()
	o.WorkerPorts = nil
	const cluster = "11111111-2222-3333-4444-555555555555"
	d.admin = func(_ context.Context, _ onec.AdminConfig, r onec.AdminRequest) (onec.AdminResult, error) {
		res := onec.AdminResult{Stats: cleanChecklistAdmin()}
		if r.Operation == "agent-admins" && r.AgentAuth == nil {
			return res, &wire.AdminRPCError{}
		}
		if r.Operation == "cluster-admins" && r.ClusterAuth == nil {
			if r.AgentAuth != nil {
				res.Stats.AgentAuthenticated = true
			}
			return res, &wire.AdminRPCError{}
		}
		if r.AgentAuth != nil {
			res.Stats.AgentAuthenticated = true
		}
		if r.ClusterAuth != nil {
			res.Stats.AuthenticatedClusters = []string{cluster}
		}
		switch r.Operation {
		case "agent-admins", "cluster-admins":
			res.Data = []onec.AdminUser{}
		case "clusters":
			res.Data = []onec.AdminCluster{{ID: cluster}}
		case "bases":
			res.Data = []onec.AdminInfoBase{{ID: "db1", Name: "Demo"}}
		}
		return res, nil
	}
	d.users = func(context.Context, onec.Config) ([]string, onec.Stats, error) {
		return []string{"alice"}, cleanChecklistStats(), nil
	}
	d.login = func(context.Context, onec.Config, onec.Credentials) checklistLogin {
		return checklistLogin{Attempted: true, Stats: cleanChecklistStats(), Err: &onec.StatusError{Operation: "login", Status: 401}}
	}
	r := executeChecklist(context.Background(), o, d, nil)
	if !r.Completed || r.Summary.Errors != 0 {
		t.Fatalf("unauthenticated admin refusal poisoned checklist: completed=%v summary=%+v", r.Completed, r.Summary)
	}
}

func TestHelpWritesToStdoutAndWebCompletionRedirectsCleanly(t *testing.T) {
	for _, args := range [][]string{{"help", "login"}, {"login", "--help"}, {"admin", "clusters", "--help"}} {
		var out, diag bytes.Buffer
		if err := run(args, &out, &diag); err != nil {
			t.Fatalf("args=%v err=%v", args, err)
		}
		if out.Len() == 0 || diag.Len() != 0 {
			t.Fatalf("args=%v expected stdout-only help, got stdout=%d stderr=%d", args, out.Len(), diag.Len())
		}
	}
	var out, diag bytes.Buffer
	err := run([]string{"web", "completion", "bash"}, &out, &diag)
	if err == nil || commandExitCode(err) != 2 || !strings.Contains(err.Error(), "onec completion") {
		t.Fatalf("web completion should redirect to onec completion: err=%v", err)
	}
	if got := completionCandidates([]string{"login-batch", "--auth"}, ""); slices.Contains(got, "windows") || !slices.Contains(got, "legacy") {
		t.Fatalf("unexpected login-batch --auth completions: %v", got)
	}
	if got := completionCandidates([]string{"admin", "set", "--setting"}, "sec"); !slices.Contains(got, "security-level") {
		t.Fatalf("missing admin set --setting completion: %v", got)
	}
	if got := completionCandidates([]string{"help", "completion"}, ""); len(got) != 0 {
		t.Fatalf("help completion should not suggest invalid shell topics: %v", got)
	}
}

type auditRefusedCleanupSession struct{}

func (*auditRefusedCleanupSession) Login(context.Context, onec.Credentials) error {
	return &onec.StatusError{Operation: "login", Status: 401}
}
func (*auditRefusedCleanupSession) Close() error { return errors.New("cleanup boom") }
func (*auditRefusedCleanupSession) Stats() onec.Stats {
	return onec.Stats{Authenticated: false, ContextReleased: false, SecurityClosed: true, Closed: true}
}

func TestLoginPoolRefusedWithCleanupErrorAndDialCancel(t *testing.T) {
	input := batchInputs{mode: "paired", users: []string{"user1"}, passwords: []string{"pass1"}}
	s, err := executeLoginBatch(context.Background(), onec.Config{Timeout: time.Second}, onec.LegacyAuth, input, 0,
		func(batchAttempt) error { return nil },
		func(context.Context, onec.Config) (batchSession, error) { return &auditRefusedCleanupSession{}, nil },
		batchExecutionOptions{workers: 1})
	if err == nil || s.NotAccepted != 1 || s.CleanupErrors != 1 || s.Errors != 0 {
		t.Fatalf("refused+cleanup_failed miscounted: %+v err=%v", s, err)
	}

	var records []batchAttempt
	_, err = executeLoginBatch(context.Background(), onec.Config{Timeout: time.Second}, onec.LegacyAuth, input, 0,
		func(r batchAttempt) error { records = append(records, r); return nil },
		func(context.Context, onec.Config) (batchSession, error) { return nil, context.Canceled },
		batchExecutionOptions{workers: 1})
	if err == nil || len(records) != 1 || records[0].Status != "cancelled" {
		t.Fatalf("canceled dial misclassified: records=%+v err=%v", records, err)
	}

	if got := wizardCommand([]string{"epf", "run", "--file", `dir\sample.epf`}, "linux"); got != `onec epf run --file 'dir\sample.epf'` {
		t.Fatalf("unix backslash not quoted: %s", got)
	}
	if err := run([]string{"help", "epf", "run", "extra"}, io.Discard, io.Discard); err == nil || commandExitCode(err) != 2 {
		t.Fatalf("excess help args should fail with exit 2: %v", err)
	}
}
