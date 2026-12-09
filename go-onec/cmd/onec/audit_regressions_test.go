package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"onec"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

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
	err := run([]string{"login", "--server", "127.0.0.1:1541", "--base", "demo", "--auth", "bogus"}, &bytes.Buffer{}, &bytes.Buffer{})
	if err == nil || commandExitCode(err) != 2 {
		t.Fatalf("expected usage exit code 2, got err=%v code=%d", err, commandExitCode(err))
	}
}
