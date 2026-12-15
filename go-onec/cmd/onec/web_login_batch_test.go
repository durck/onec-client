package main

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"onec/webauth"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

type fakeWebSession struct {
	login       func(webauth.Credentials) (webauth.LoginResult, error)
	hasSession  bool
	logoutErr   error
	closeErr    error
	logoutCalls int
	closeCalls  int
}

func (s *fakeWebSession) Login(_ context.Context, c webauth.Credentials) (webauth.LoginResult, error) {
	if s.login != nil {
		return s.login(c)
	}
	return webauth.LoginResult{Method: "legacy", CredentialsSubmitted: true, Authenticated: true, ApplicationReady: true}, nil
}

func (s *fakeWebSession) Logout(context.Context) error {
	s.logoutCalls++
	return s.logoutErr
}
func (s *fakeWebSession) SessionPresent() bool { return s.hasSession }
func (s *fakeWebSession) Close() error {
	s.closeCalls++
	return s.closeErr
}

func webBatchTestInput(users, passwords []string) batchInputs {
	return batchInputs{mode: "paired", users: users, passwords: passwords}
}

func TestWebBatchLoginStatusClassification(t *testing.T) {
	live := context.Background()
	expired, cancelExpired := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancelExpired()
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	ok := webauth.LoginResult{Method: "v3", CredentialsSubmitted: true, Authenticated: true, ApplicationReady: true}
	cases := []struct {
		name    string
		result  webauth.LoginResult
		err     error
		parent  context.Context
		attempt context.Context
		status  string
		code    int
		proceed bool
	}{
		{"accepted", ok, nil, live, live, "accepted", 0, true},
		{"anonymous", webauth.LoginResult{AuthenticationNotRequired: true}, nil, live, live, "authentication_not_required", 0, false},
		{"unconfirmed", webauth.LoginResult{Method: "legacy"}, nil, live, live, "unconfirmed_login", 0, false},
		{"password_change", webauth.LoginResult{CredentialsSubmitted: true, Authenticated: true}, &webauth.Error{Operation: "login", Kind: "password_change_required", Status: 200}, live, live, "password_change_required", 200, true},
		{"refused", webauth.LoginResult{CredentialsSubmitted: true}, &webauth.Error{Operation: "login", Kind: "authentication_refused", Status: 402}, live, live, "not_accepted", 402, true},
		{"refused_401", webauth.LoginResult{CredentialsSubmitted: true}, &webauth.Error{Operation: "login", Kind: "http_auth_required_or_refused", Status: 401}, live, live, "not_accepted", 401, true},
		{"prelogin_401", webauth.LoginResult{}, &webauth.Error{Operation: "login", Kind: "http_auth_required_or_refused", Status: 401}, live, live, "unexpected_http_status", 401, false},
		{"forbidden", webauth.LoginResult{CredentialsSubmitted: true}, &webauth.Error{Operation: "login", Kind: "forbidden", Status: 403}, live, live, "policy_or_limit", 403, false},
		{"rate_limit", webauth.LoginResult{CredentialsSubmitted: true}, &webauth.Error{Operation: "login", Kind: "unexpected_status", Status: 429}, live, live, "policy_or_limit", 429, false},
		{"two_factor", webauth.LoginResult{}, &webauth.Error{Operation: "login", Kind: "second_factor_required", Status: 200, Reason: -14}, live, live, "second_factor_required", 200, false},
		{"external_factor", webauth.LoginResult{}, &webauth.Error{Operation: "login", Kind: "external_second_factor_required"}, live, live, "external_second_factor_required", 0, false},
		{"proof_error", webauth.LoginResult{CredentialsSubmitted: true}, &webauth.Error{Operation: "login", Kind: "credential_proof_failed"}, live, live, "protocol_or_io_error", 0, false},
		{"deadline", webauth.LoginResult{}, &webauth.Error{Operation: "login", Kind: "transport_failed"}, live, expired, "timeout", 0, false},
		{"cancelled", webauth.LoginResult{}, &webauth.Error{Operation: "login", Kind: "transport_failed"}, cancelled, live, "cancelled", 0, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status, code, proceed := batchWebLoginStatus(tc.result, tc.err, tc.parent, tc.attempt)
			if status != tc.status || code != tc.code || proceed != tc.proceed {
				t.Fatalf("got (%q,%d,%v), want (%q,%d,%v)", status, code, proceed, tc.status, tc.code, tc.proceed)
			}
		})
	}
}

func TestWebBatchConnectStatusClassification(t *testing.T) {
	expired, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	cases := []struct {
		err    error
		status string
		code   int
	}{
		{&webauth.Error{Operation: "connect", Kind: "dns_failed"}, "connection_failed", 0},
		{&webauth.Error{Operation: "bootstrap", Kind: "transport_failed"}, "connection_failed", 0},
		{&webauth.Error{Operation: "bootstrap", Kind: "unexpected_status", Status: 404}, "unexpected_http_status", 404},
		{&webauth.Error{Operation: "bootstrap", Kind: "forbidden", Status: 403}, "policy_or_limit", 403},
		{&webauth.Error{Operation: "bootstrap", Kind: "unrecognized_web_client"}, "protocol_or_io_error", 0},
		{&webauth.Error{Operation: "bootstrap", Kind: "transport_failed"}, "timeout", 0},
	}
	for i, tc := range cases {
		attempt := context.Background()
		if i == len(cases)-1 {
			attempt = expired
		}
		status, code := batchWebConnectStatus(tc.err, context.Background(), attempt)
		if status != tc.status || code != tc.code {
			t.Fatalf("case %d: got (%q,%d), want (%q,%d)", i, status, code, tc.status, tc.code)
		}
	}
}

func TestWebLoginBatchPoolContinuesAfterRefusalAndLogsOut(t *testing.T) {
	var sessions []*fakeWebSession
	dial := func(context.Context, webauth.Config) (webBatchSession, error) {
		s := &fakeWebSession{hasSession: true}
		if len(sessions) == 0 {
			s.login = func(webauth.Credentials) (webauth.LoginResult, error) {
				return webauth.LoginResult{CredentialsSubmitted: true},
					&webauth.Error{Operation: "login", Kind: "authentication_refused", Status: 402}
			}
		}
		sessions = append(sessions, s)
		return s, nil
	}
	var records []batchWebAttempt
	summary, err := executeWebLoginBatch(context.Background(), webauth.Config{Timeout: time.Second}, "auto",
		webBatchTestInput([]string{"alice", "bob"}, []string{"p1", "p2"}), 0,
		func(r batchWebAttempt) error { records = append(records, r); return nil }, dial, 1)
	if err != nil || !summary.Completed || summary.Accepted != 1 || summary.NotAccepted != 1 || summary.Errors != 0 {
		t.Fatalf("unexpected summary=%+v err=%v", summary, err)
	}
	if len(sessions) != 2 || len(records) != 2 {
		t.Fatalf("expected two attempts, got sessions=%d records=%d", len(sessions), len(records))
	}
	if records[0].Status != "not_accepted" || records[0].HTTPStatus != 402 || !records[0].LogoutAttempted || !records[0].LogoutConfirmed {
		t.Fatalf("refusal record mismatch: %+v", records[0])
	}
	if records[1].Status != "accepted" || !records[1].LoginConfirmed || !records[1].ApplicationReady || !records[1].LogoutConfirmed {
		t.Fatalf("accepted record mismatch: %+v", records[1])
	}
	for _, s := range sessions {
		if s.logoutCalls != 1 || s.closeCalls != 1 {
			t.Fatalf("expected one logout and close per session, got logout=%d close=%d", s.logoutCalls, s.closeCalls)
		}
	}
}

func TestWebLoginBatchPoolCleanupFailureStopsAndKeepsAccounting(t *testing.T) {
	session := &fakeWebSession{hasSession: true, logoutErr: errors.New("logout failed")}
	dial := func(context.Context, webauth.Config) (webBatchSession, error) { return session, nil }
	var records []batchWebAttempt
	summary, err := executeWebLoginBatch(context.Background(), webauth.Config{Timeout: time.Second}, "legacy",
		webBatchTestInput([]string{"alice", "bob"}, []string{"p1", "p2"}), 0,
		func(r batchWebAttempt) error { records = append(records, r); return nil }, dial, 1)
	if err == nil || summary.Completed || summary.StoppedReason != "cleanup_failed" || summary.Accepted != 1 || summary.CleanupErrors != 1 {
		t.Fatalf("unexpected cleanup summary=%+v err=%v", summary, err)
	}
	if len(records) != 1 || records[0].Status != "cleanup_failed" || !records[0].LoginConfirmed || !records[0].CleanupError || records[0].LogoutConfirmed {
		t.Fatalf("unexpected cleanup record: %+v", records)
	}
	if session.logoutCalls != 1 || session.closeCalls != 1 {
		t.Fatalf("cleanup calls: logout=%d close=%d", session.logoutCalls, session.closeCalls)
	}
}

func TestWebLoginBatchPoolContinuesAfterPasswordChangeRequired(t *testing.T) {
	dial := func(context.Context, webauth.Config) (webBatchSession, error) {
		return &fakeWebSession{hasSession: true, login: func(webauth.Credentials) (webauth.LoginResult, error) {
			return webauth.LoginResult{CredentialsSubmitted: true, Authenticated: true},
				&webauth.Error{Operation: "login", Kind: "password_change_required", Status: 200}
		}}, nil
	}
	var records []batchWebAttempt
	summary, err := executeWebLoginBatch(context.Background(), webauth.Config{Timeout: time.Second}, "v3",
		webBatchTestInput([]string{"alice", "bob"}, []string{"p1", "p2"}), 0,
		func(r batchWebAttempt) error { records = append(records, r); return nil }, dial, 1)
	if err != nil || !summary.Completed || summary.Accepted != 2 || len(records) != 2 {
		t.Fatalf("unexpected summary=%+v records=%+v err=%v", summary, records, err)
	}
	if records[0].Status != "password_change_required" || !records[0].LoginConfirmed || records[0].ApplicationReady {
		t.Fatalf("unexpected record: %+v", records[0])
	}
}

func TestWebLoginBatchPoolStopsOnSecondFactorAndLogsOut(t *testing.T) {
	session := &fakeWebSession{hasSession: true, login: func(webauth.Credentials) (webauth.LoginResult, error) {
		return webauth.LoginResult{}, &webauth.Error{Operation: "login", Kind: "second_factor_required", Reason: -14}
	}}
	dial := func(context.Context, webauth.Config) (webBatchSession, error) { return session, nil }
	var records []batchWebAttempt
	summary, err := executeWebLoginBatch(context.Background(), webauth.Config{Timeout: time.Second}, "v3",
		webBatchTestInput([]string{"alice", "bob"}, []string{"p1", "p2"}), 0,
		func(r batchWebAttempt) error { records = append(records, r); return nil }, dial, 1)
	if err == nil || summary.Completed || summary.StoppedReason != "second_factor_required" || summary.Errors != 1 || len(records) != 1 {
		t.Fatalf("unexpected second-factor summary=%+v records=%+v err=%v", summary, records, err)
	}
	if records[0].ErrorKind != "second_factor_required" || records[0].ErrorReason != -14 || !records[0].LogoutAttempted || !records[0].LogoutConfirmed {
		t.Fatalf("unexpected record: %+v", records[0])
	}
	if session.logoutCalls != 1 || session.closeCalls != 1 {
		t.Fatalf("expected logout and close, got %d/%d", session.logoutCalls, session.closeCalls)
	}
}

func TestWebPreviewPrivacyNotice(t *testing.T) {
	var out, diag bytes.Buffer
	if err := run([]string{"web", "login-batch", "--help"}, &out, &diag); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Preview reads supplied files, including password files") {
		t.Fatal("missing password file disclosure")
	}
}

func TestWebPreviewNoSecretInput(t *testing.T) {
	users := filepath.Join(t.TempDir(), "users.txt")
	if err := os.WriteFile(users, []byte("fixture\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var out, diag bytes.Buffer
	args := []string{"web", "login-batch", "--url", "https://example.invalid/demo/", "--mode", "shared", "--users-file", users}
	if err := run(args, &out, &diag); err != nil {
		t.Fatal(err)
	}
	var preview map[string]any
	if err := json.Unmarshal(out.Bytes(), &preview); err != nil {
		t.Fatal(err)
	}
	if preview["credentials_read"] != false || preview["password_file_read"] != false || preview["network_requests_sent"] != false {
		t.Fatal("preview misreported secret access without a password file")
	}
}

func TestWebLoginBatchPreviewOfflineAndSecretFree(t *testing.T) {
	dir := t.TempDir()
	users := filepath.Join(dir, "users.txt")
	passwords := filepath.Join(dir, "passwords.txt")
	if err := os.WriteFile(users, []byte("alice\nbob\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(passwords, []byte("secret-one\nsecret-two\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var out, diag bytes.Buffer
	args := []string{"web", "login-batch", "--url", "https://example.invalid/demo/ru_RU/", "--mode", "matrix",
		"--users-file", users, "--passwords-file", passwords, "--workers", "3", "--interval", "0s", "--format", "csv"}
	if err := run(args, &out, &diag); err != nil {
		t.Fatal(err)
	}
	var preview map[string]any
	if err := json.Unmarshal(out.Bytes(), &preview); err != nil {
		t.Fatalf("preview is not JSON: %v\n%s", err, out.String())
	}
	if preview["operation"] != "web login-batch" || preview["mode"] != "preview" || preview["attempts"] != float64(4) ||
		preview["users"] != float64(2) || preview["password_records"] != float64(2) || preview["workers"] != float64(3) ||
		preview["network_requests_sent"] != false || preview["password_file_read"] != true || preview["password_input_required"] != false ||
		preview["logout_planned"] != true || preview["batch_mode"] != "matrix" || preview["users_source"] != "file" || preview["users_known"] != true {
		t.Fatalf("unexpected preview: %v", preview)
	}
	if preview["credentials_read"] != true {
		t.Error("preview denied reading the supplied password file")
	}
	output := out.String() + diag.String()
	if strings.Contains(output, "secret-one") || strings.Contains(output, "secret-two") {
		t.Fatal("preview leaked password contents")
	}
}

func TestWebLoginBatchUsersSourcePreviewStaysOffline(t *testing.T) {
	dir := t.TempDir()
	passwords := filepath.Join(dir, "passwords.txt")
	if err := os.WriteFile(passwords, []byte("secret-one\nsecret-two\n"), 0600); err != nil {
		t.Fatal(err)
	}
	fetched := false
	fetchUsers := func(context.Context, webauth.Config) ([]string, error) {
		fetched = true
		return []string{"will not be used"}, nil
	}
	dial := func(context.Context, webauth.Config) (webBatchSession, error) {
		t.Fatal("preview must not dial")
		return nil, nil
	}
	var out, diag bytes.Buffer
	args := []string{"--url", "https://example.invalid/demo/ru_RU/", "--mode", "paired",
		"--users-source", "users", "--passwords-file", passwords, "--interval", "0s"}
	if err := runWebLoginBatchWith(args, &out, &diag, fetchUsers, dial); err != nil {
		t.Fatal(err)
	}
	if fetched {
		t.Fatal("preview contacted the users endpoint")
	}
	var preview map[string]any
	if err := json.Unmarshal(out.Bytes(), &preview); err != nil {
		t.Fatalf("preview is not JSON: %v\n%s", err, out.String())
	}
	if preview["users_source"] != "users" || preview["users_known"] != false ||
		preview["network_requests_sent"] != false || preview["password_file_read"] != true {
		t.Fatalf("unexpected preview: %v", preview)
	}
	if _, ok := preview["users"]; ok {
		t.Fatalf("preview claimed a user count without fetching: %v", preview)
	}
	if _, ok := preview["attempts"]; ok {
		t.Fatalf("preview claimed an attempt count without fetching: %v", preview)
	}
	if preview["credentials_read"] != true {
		t.Error("preview denied reading the supplied password file")
	}
	if strings.Contains(out.String()+diag.String(), "secret-one") {
		t.Fatal("preview leaked password contents")
	}
}

func TestWebLoginBatchUsersSourceFetchAndApply(t *testing.T) {
	dir := t.TempDir()
	passwords := filepath.Join(dir, "passwords.txt")
	report := filepath.Join(dir, "report.jsonl")
	if err := os.WriteFile(passwords, []byte("secret-one\nsecret-two\n"), 0600); err != nil {
		t.Fatal(err)
	}
	fetches := 0
	names := []string{"Alice Smith", "Bob  Jones"}
	fetchUsers := func(context.Context, webauth.Config) ([]string, error) {
		fetches++
		return append([]string(nil), names...), nil
	}
	dial := func(context.Context, webauth.Config) (webBatchSession, error) {
		return &fakeWebSession{hasSession: true}, nil
	}
	var out, diag bytes.Buffer
	args := []string{"--url", "https://example.invalid/demo/ru_RU/", "--mode", "paired",
		"--users-source", "users", "--passwords-file", passwords, "--interval", "0s",
		"--execute", "--report-file", report}
	if err := runWebLoginBatchWith(args, &out, &diag, fetchUsers, dial); err != nil {
		t.Fatal(err)
	}
	if fetches != 1 {
		t.Fatalf("expected one user-list fetch, got %d", fetches)
	}
	data, err := os.ReadFile(report)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 4 {
		t.Fatalf("expected plan + 2 attempts + summary, got %d:\n%s", len(lines), data)
	}
	var plan, first, second, summary map[string]any
	for i, target := range []*map[string]any{&plan, &first, &second, &summary} {
		if err := json.Unmarshal([]byte(lines[i]), target); err != nil {
			t.Fatalf("line %d: %v", i+1, err)
		}
	}
	if plan["users_source"] != "users" || plan["users_known"] != true || plan["users"] != float64(2) || plan["attempts"] != float64(2) {
		t.Fatalf("unexpected plan: %v", plan)
	}
	if first["username"] != "Alice Smith" || second["username"] != "Bob  Jones" {
		t.Fatalf("user names with spaces were not preserved: %v / %v", first["username"], second["username"])
	}
	if summary["completed"] != true || summary["accepted"] != float64(2) {
		t.Fatalf("unexpected summary: %v", summary)
	}
	if strings.Contains(string(data), "secret-one") {
		t.Fatal("report leaked password")
	}
}

func TestWebLoginBatchUsersSourceFailureCreatesNoReportOrAttempts(t *testing.T) {
	dir := t.TempDir()
	passwords := filepath.Join(dir, "passwords.txt")
	report := filepath.Join(dir, "report.jsonl")
	if err := os.WriteFile(passwords, []byte("secret\n"), 0600); err != nil {
		t.Fatal(err)
	}
	dialed := false
	fetchUsers := func(context.Context, webauth.Config) ([]string, error) {
		return nil, &webauth.Error{Operation: "users", Kind: "unexpected_content_type"}
	}
	dial := func(context.Context, webauth.Config) (webBatchSession, error) {
		dialed = true
		return nil, errors.New("must not dial")
	}
	var out, diag bytes.Buffer
	args := []string{"--url", "https://example.invalid/demo/ru_RU/", "--mode", "shared",
		"--users-source", "users", "--passwords-file", passwords, "--execute", "--report-file", report}
	err := runWebLoginBatchWith(args, &out, &diag, fetchUsers, dial)
	if err == nil || !strings.Contains(err.Error(), "anonymous user list") {
		t.Fatalf("expected a user-list fetch error, got %v", err)
	}
	if dialed {
		t.Fatal("batch dialed despite a failed user-list fetch")
	}
	if _, statErr := os.Stat(report); !os.IsNotExist(statErr) {
		t.Fatalf("report file was created after a failed fetch: %v", statErr)
	}
}

func TestWebLoginBatchUsersSourceRejectsDuplicates(t *testing.T) {
	dir := t.TempDir()
	passwords := filepath.Join(dir, "passwords.txt")
	if err := os.WriteFile(passwords, []byte("secret\n"), 0600); err != nil {
		t.Fatal(err)
	}
	fetchUsers := func(context.Context, webauth.Config) ([]string, error) {
		return []string{"alice", "ALICE"}, nil
	}
	dial := func(context.Context, webauth.Config) (webBatchSession, error) {
		t.Fatal("duplicate users must be rejected before dialing")
		return nil, nil
	}
	var out, diag bytes.Buffer
	args := []string{"--url", "https://example.invalid/demo/ru_RU/", "--mode", "paired",
		"--users-source", "users", "--passwords-file", passwords, "--execute"}
	if err := runWebLoginBatchWith(args, &out, &diag, fetchUsers, dial); err == nil || !strings.Contains(err.Error(), "duplicate user") {
		t.Fatalf("expected duplicate-user rejection, got %v", err)
	}
}

func TestWebLoginBatchApplyJSONLReport(t *testing.T) {
	dir := t.TempDir()
	users := filepath.Join(dir, "users.txt")
	passwords := filepath.Join(dir, "passwords.txt")
	report := filepath.Join(dir, "report.jsonl")
	if err := os.WriteFile(users, []byte("alice\nbob\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(passwords, []byte("secret-one\nsecret-two\n"), 0600); err != nil {
		t.Fatal(err)
	}
	attempt := 0
	dial := func(context.Context, webauth.Config) (webBatchSession, error) {
		i := attempt
		attempt++
		s := &fakeWebSession{hasSession: true}
		if i == 1 {
			s.login = func(webauth.Credentials) (webauth.LoginResult, error) {
				return webauth.LoginResult{Method: "legacy", WebVersion: "8.3.18.1208", CredentialsSubmitted: true},
					&webauth.Error{Operation: "login", Kind: "authentication_refused", Status: 402}
			}
		} else {
			s.login = func(webauth.Credentials) (webauth.LoginResult, error) {
				return webauth.LoginResult{Method: "legacy", WebVersion: "8.3.18.1208", CredentialsSubmitted: true, Authenticated: true, ApplicationReady: true}, nil
			}
		}
		return s, nil
	}
	var out, diag bytes.Buffer
	args := []string{"--url", "https://example.invalid/demo/ru_RU/", "--mode", "paired",
		"--auth", "legacy", "--users-file", users, "--passwords-file", passwords, "--interval", "0s",
		"--execute", "--report-file", report}
	fetchUsers := func(context.Context, webauth.Config) ([]string, error) {
		return nil, errors.New("users source is file; fetch must not be called")
	}
	if err := runWebLoginBatchWith(args, &out, &diag, fetchUsers, dial); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(report)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 4 {
		t.Fatalf("expected plan + 2 attempts + summary, got %d lines:\n%s", len(lines), data)
	}
	var plan, first, second, summary map[string]any
	for i, target := range []*map[string]any{&plan, &first, &second, &summary} {
		if err := json.Unmarshal([]byte(lines[i]), target); err != nil {
			t.Fatalf("line %d: %v", i+1, err)
		}
	}
	if plan["event"] != "plan" || plan["mode"] != "apply" || plan["password_input_required"] != false {
		t.Fatalf("unexpected plan: %v", plan)
	}
	if first["event"] != "attempt" || first["status"] != "accepted" || first["logout_confirmed"] != true || first["client_closed"] != true || first["cleanup_error"] != false {
		t.Fatalf("unexpected first attempt: %v", first)
	}
	if second["status"] != "not_accepted" || second["http_status"] != float64(402) || second["logout_confirmed"] != true || second["error_kind"] != "authentication_refused" {
		t.Fatalf("unexpected second attempt: %v", second)
	}
	if summary["event"] != "summary" || summary["completed"] != true || summary["accepted"] != float64(1) || summary["not_accepted"] != float64(1) || summary["errors"] != float64(0) {
		t.Fatalf("unexpected summary: %v", summary)
	}
	if strings.Contains(string(data), "secret-one") || strings.Contains(string(data), "secret-two") {
		t.Fatal("report leaked password contents")
	}
}

func TestWebLoginBatchApplyCSVReport(t *testing.T) {
	dir := t.TempDir()
	users := filepath.Join(dir, "users.txt")
	passwords := filepath.Join(dir, "passwords.txt")
	report := filepath.Join(dir, "report.csv")
	if err := os.WriteFile(users, []byte("=formula\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(passwords, []byte("secret\n"), 0600); err != nil {
		t.Fatal(err)
	}
	dial := func(context.Context, webauth.Config) (webBatchSession, error) {
		return &fakeWebSession{hasSession: true}, nil
	}
	var out, diag bytes.Buffer
	args := []string{"--url", "https://example.invalid/demo/ru_RU/", "--mode", "shared",
		"--users-file", users, "--passwords-file", passwords, "--interval", "0s", "--format", "csv",
		"--execute", "--report-file", report}
	fetchUsers := func(context.Context, webauth.Config) ([]string, error) {
		return nil, errors.New("users source is file; fetch must not be called")
	}
	if err := runWebLoginBatchWith(args, &out, &diag, fetchUsers, dial); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(report)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(bytes.NewReader(data)).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || len(rows[0]) != 22 || len(rows[1]) != 22 {
		t.Fatalf("unexpected CSV shape: rows=%d header=%d row=%d", len(rows), len(rows[0]), len(rows[1]))
	}
	if rows[1][3] != "'=formula" || rows[1][6] != "accepted" {
		t.Fatalf("unexpected CSV row: %v", rows[1])
	}
	var summary batchWebSummary
	if err := json.Unmarshal(diag.Bytes(), &summary); err != nil {
		t.Fatalf("CSV summary missing from diagnostics: %v\n%s", err, diag.String())
	}
	if !summary.Completed || summary.Accepted != 1 {
		t.Fatalf("unexpected CSV summary: %+v", summary)
	}
	if strings.Contains(string(data), "secret") {
		t.Fatal("CSV report leaked password")
	}
}

func TestWebLoginBatchValidationAndHelp(t *testing.T) {
	cases := [][]string{
		{"web", "login-batch", "--url", "https://example.invalid/demo/ru_RU/", "--mode", "bogus", "--users-file", "u.txt"},
		{"web", "login-batch", "--url", "https://example.invalid/demo/ru_RU/", "--mode", "shared", "--users-file", "u.txt", "--auth", "windows"},
		{"web", "login-batch", "--url", "https://example.invalid/demo/ru_RU/", "--mode", "shared", "--users-file", "u.txt", "--password-stdin", "--passwords-file", "p.txt"},
		{"web", "login-batch", "--url", "https://example.invalid/demo/ru_RU/", "--mode", "shared", "--users-file", "u.txt", "--workers", "17"},
		{"web", "login-batch", "--url", "http://example.invalid/demo/ru_RU/", "--mode", "shared", "--users-file", "u.txt"},
		{"web", "login-batch", "--url", "https://example.invalid/demo/ru_RU/", "--mode", "shared", "--users-source", "bogus"},
		{"web", "login-batch", "--url", "https://example.invalid/demo/ru_RU/", "--mode", "shared", "--users-source", "users", "--users-file", "u.txt"},
		{"web", "login-batch", "--url", "https://example.invalid/demo/ru_RU/", "--mode", "shared"},
	}
	for _, args := range cases {
		var out, diag bytes.Buffer
		err := run(args, &out, &diag)
		if err == nil || commandExitCode(err) != 2 {
			t.Fatalf("args=%v expected exit 2, got err=%v code=%d", args, err, commandExitCode(err))
		}
	}
	var out, diag bytes.Buffer
	if err := run([]string{"--verbose", "help", "web", "login-batch"}, &out, &diag); err != nil {
		t.Fatal(err)
	}
	help := out.String()
	for _, want := range []string{"Usage: onec web login-batch", "--url", "--mode", "--users-file", "--users-source", "--passwords-file", "--password-stdin", "--auth", "--workers", "--interval", "--max-attempts", "--format", "--report-file", "--execute", "--insecure", "--allow-http", "--timeout"} {
		if !strings.Contains(help, want) {
			t.Errorf("help missing %s:\n%s", want, help)
		}
	}
	if !slices.Contains(completionCandidates([]string{"web"}, "login"), "login-batch") {
		t.Fatal("web login-batch missing from completion")
	}
	if got := completionCandidates([]string{"web", "login-batch", "--auth"}, "l"); !slices.Contains(got, "legacy") || slices.Contains(got, "windows") {
		t.Fatalf("unexpected web login-batch auth completions: %v", got)
	}
	if got := completionCandidates([]string{"web", "login-batch", "--users-source"}, ""); !slices.Contains(got, "file") || !slices.Contains(got, "users") {
		t.Fatalf("unexpected --users-source completions: %v", got)
	}
}
