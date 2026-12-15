package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"onec"
	"onec/webauth"
	"onec/webprobe"
	"path/filepath"
	"strings"
	"testing"
)

const checklistWebURL = "https://example.test/demo/ru_RU/"

func checklistWebReport(complete bool, findings int) webprobe.Report {
	report := webprobe.Report{Complete: complete, Findings: []webprobe.Finding{}, Results: []webprobe.Result{
		{Request: webprobe.Request{ID: "entry"}, Status: 200, Kind: "text"},
		{Request: webprobe.Request{ID: "users"}, Status: 200, Kind: "text", ContentType: "text/plain"},
	}}
	for i := 0; i < findings; i++ {
		report.Findings = append(report.Findings, webprobe.Finding{Severity: "warn", Code: "nonempty_users_payload", Endpoint: "users", Message: "Anonymous users endpoint returned 2 account name(s)"})
	}
	return report
}

func checklistWebOptions() checklistOptions {
	o := checklistTestOptions()
	o.Targets = []string{checklistWebURL}
	o.WorkerPorts = nil
	return o
}

func TestChecklistWebTargetFindsEmptyPassword(t *testing.T) {
	o := checklistWebOptions()
	d := checklistTestDeps()
	d.resolve = func(context.Context, string) (string, error) {
		t.Fatal("native resolve called for web target")
		return "", nil
	}
	d.admin = func(context.Context, onec.AdminConfig, onec.AdminRequest) (onec.AdminResult, error) {
		t.Fatal("native admin called for web target")
		return onec.AdminResult{}, nil
	}
	d.webEnum = func(_ context.Context, cfg webprobe.Config) (webprobe.Report, error) {
		if cfg.URL != checklistWebURL {
			t.Fatalf("enum URL=%q", cfg.URL)
		}
		return checklistWebReport(true, 1), nil
	}
	d.webUsers = func(_ context.Context, cfg webauth.Config) ([]string, error) {
		if cfg.URL != checklistWebURL {
			t.Fatalf("users URL=%q", cfg.URL)
		}
		return []string{"alice", "ALICE", "bob"}, nil
	}
	var attempts []string
	d.webLogin = func(_ context.Context, cfg webauth.Config, cred webauth.Credentials) checklistWebLogin {
		if cfg.URL != checklistWebURL || cred.Password != "" || cred.Method != "legacy" {
			t.Fatalf("unexpected web login: cfg=%+v cred=%q/%q", cfg, cred.Username, cred.Method)
		}
		attempts = append(attempts, cred.Username)
		if cred.Username == "alice" {
			return checklistWebLogin{
				Attempted: true, LogoutAttempted: true, LogoutConfirmed: true,
				Result: webauth.LoginResult{Method: "legacy", CredentialsSubmitted: true, Authenticated: true, ApplicationReady: true, SessionPresent: true},
			}
		}
		return checklistWebLogin{
			Attempted: true, LogoutAttempted: true, LogoutConfirmed: true,
			Result: webauth.LoginResult{CredentialsSubmitted: true},
			Err:    &webauth.Error{Operation: "login", Kind: "authentication_refused", Status: 402},
		}
	}
	r := executeChecklist(context.Background(), o, d, nil)
	if !r.Completed || strings.Join(attempts, ",") != "alice,bob" || r.Summary.Targets != 1 || r.Summary.WebTargets != 1 ||
		r.Summary.Users != 2 || r.Summary.CredentialAttempts != 2 || r.Summary.Findings != 1 || r.Summary.NotAccepted != 1 {
		t.Fatalf("attempts=%v summary=%+v completed=%v", attempts, r.Summary, r.Completed)
	}
	statuses := map[string]int{}
	for _, row := range r.Results {
		if row.Target != checklistWebURL {
			t.Fatalf("web row target=%q", row.Target)
		}
		statuses[row.Check+"/"+row.Status]++
	}
	if statuses["web_enum/info"] != 1 || statuses["web_warning/info"] != 1 || statuses["web_users/info"] != 1 ||
		statuses["web_empty_password/finding"] != 1 || statuses["web_empty_password/not_accepted"] != 1 {
		t.Fatalf("statuses=%v results=%+v", statuses, r.Results)
	}
	if !strings.Contains(strings.Join(r.Limitations, " "), "Web targets") {
		t.Fatal("missing web limitation")
	}
}

func TestChecklistWebStopsAndSkipsAfterOperationalFailure(t *testing.T) {
	o := checklistWebOptions()
	d := checklistTestDeps()
	d.webEnum = func(context.Context, webprobe.Config) (webprobe.Report, error) {
		return checklistWebReport(true, 0), nil
	}
	d.webUsers = func(context.Context, webauth.Config) ([]string, error) {
		return []string{"alice", "bob", "carol"}, nil
	}
	calls := 0
	d.webLogin = func(context.Context, webauth.Config, webauth.Credentials) checklistWebLogin {
		calls++
		return checklistWebLogin{
			Attempted: true, LogoutAttempted: true, LogoutConfirmed: true,
			Result: webauth.LoginResult{CredentialsSubmitted: true, SessionPresent: true},
			Err:    &webauth.Error{Operation: "login", Kind: "second_factor_required", Status: 200, Reason: -14},
		}
	}
	r := executeChecklist(context.Background(), o, d, nil)
	if r.Completed || calls != 1 || r.Summary.Errors != 1 || r.Summary.Skipped != 1 || r.Summary.Users != 3 {
		t.Fatalf("calls=%d summary=%+v completed=%v", calls, r.Summary, r.Completed)
	}
	var skipped *checklistResult
	for i := range r.Results {
		if r.Results[i].Status == "skipped" && r.Results[i].Check == "web_empty_password" {
			skipped = &r.Results[i]
		}
	}
	if skipped == nil || skipped.Count != 2 || skipped.User != "" || skipped.Attempted {
		t.Fatalf("missing remaining-user coverage: %+v", skipped)
	}
}

func TestChecklistWebCleanupFailureKeepsFinding(t *testing.T) {
	o := checklistWebOptions()
	d := checklistTestDeps()
	d.webEnum = func(context.Context, webprobe.Config) (webprobe.Report, error) {
		return checklistWebReport(true, 0), nil
	}
	d.webUsers = func(context.Context, webauth.Config) ([]string, error) { return []string{"alice", "bob"}, nil }
	d.webLogin = func(context.Context, webauth.Config, webauth.Credentials) checklistWebLogin {
		return checklistWebLogin{
			Attempted: true, LogoutAttempted: true, LogoutConfirmed: false, CleanupErr: errors.New("logout failed"),
			Result: webauth.LoginResult{CredentialsSubmitted: true, Authenticated: true, ApplicationReady: true, SessionPresent: true},
		}
	}
	r := executeChecklist(context.Background(), o, d, nil)
	if r.Completed || r.Summary.Findings != 1 || r.Summary.Errors != 1 || r.Summary.Skipped != 1 {
		t.Fatalf("summary=%+v", r.Summary)
	}
	foundFinding, foundSkipped := false, false
	for _, row := range r.Results {
		if row.Check == "web_empty_password" && row.User == "alice" {
			foundFinding = row.Status == "finding" && row.CleanupFailed
		}
		if row.Check == "web_empty_password" && row.Status == "skipped" && row.Count == 1 {
			foundSkipped = true
		}
	}
	if !foundFinding || !foundSkipped {
		t.Fatalf("lost finding or skipped coverage: %+v", r.Results)
	}
}

func TestChecklistWebIncompleteInventorySkipsLogin(t *testing.T) {
	o := checklistWebOptions()
	d := checklistTestDeps()
	d.webEnum = func(context.Context, webprobe.Config) (webprobe.Report, error) {
		return checklistWebReport(false, 0), errors.New("incomplete")
	}
	d.webUsers = func(context.Context, webauth.Config) ([]string, error) {
		t.Fatal("users fetched after incomplete inventory")
		return nil, nil
	}
	d.webLogin = func(context.Context, webauth.Config, webauth.Credentials) checklistWebLogin {
		t.Fatal("login attempted after incomplete inventory")
		return checklistWebLogin{}
	}
	r := executeChecklist(context.Background(), o, d, nil)
	if r.Completed || r.Summary.Errors != 1 || r.Summary.Skipped != 1 || r.Summary.CredentialAttempts != 0 {
		t.Fatalf("summary=%+v", r.Summary)
	}
	checks := map[string]int{}
	for _, row := range r.Results {
		checks[row.Check+"/"+row.Status]++
	}
	if checks["web_enum/error"] != 1 || checks["web_empty_password/skipped"] != 1 {
		t.Fatalf("checks=%v", checks)
	}
}

func TestChecklistWebUsersFailureCarriesHTTPStatus(t *testing.T) {
	o := checklistWebOptions()
	d := checklistTestDeps()
	d.webEnum = func(context.Context, webprobe.Config) (webprobe.Report, error) {
		return checklistWebReport(true, 0), nil
	}
	d.webUsers = func(context.Context, webauth.Config) ([]string, error) {
		return nil, &webauth.Error{Operation: "users", Kind: "http_auth_required_or_refused", Status: 401}
	}
	d.webLogin = func(context.Context, webauth.Config, webauth.Credentials) checklistWebLogin {
		t.Fatal("login attempted after user-list failure")
		return checklistWebLogin{}
	}
	r := executeChecklist(context.Background(), o, d, nil)
	if r.Completed || r.Summary.Errors != 1 || len(r.Results) == 0 {
		t.Fatalf("summary=%+v results=%+v", r.Summary, r.Results)
	}
	last := r.Results[len(r.Results)-1]
	if last.Check != "web_users" || last.Status != "error" || last.HTTPStatus != 401 {
		t.Fatalf("users failure row=%+v", last)
	}
}

func TestChecklistNativeExplicitAgentPort(t *testing.T) {
	o := checklistTestOptions()
	o.Targets = []string{"192.0.2.10:2540"}
	o.WorkerPorts = nil
	d := checklistTestDeps()
	d.resolve = func(_ context.Context, host string) (string, error) {
		if host != "192.0.2.10" {
			t.Fatalf("resolved host=%q, port leaked into DNS", host)
		}
		return "192.0.2.10", nil
	}
	var agents []string
	d.admin = func(_ context.Context, cfg onec.AdminConfig, request onec.AdminRequest) (onec.AdminResult, error) {
		agents = append(agents, cfg.Agent)
		if cfg.Agent != "192.0.2.10:2540" {
			t.Fatalf("agent endpoint=%q", cfg.Agent)
		}
		return onec.AdminResult{Stats: cleanChecklistAdmin(), Data: []onec.AdminCluster{}}, nil
	}
	r := executeChecklist(context.Background(), o, d, nil)
	if len(agents) == 0 || r.Summary.Targets != 1 || r.Summary.WebTargets != 0 {
		t.Fatalf("agents=%v summary=%+v", agents, r.Summary)
	}
	found := false
	for _, row := range r.Results {
		if row.Target == "192.0.2.10:2540" && row.AgentPort == 2540 && strings.HasPrefix(row.Endpoint, "192.0.2.10:2540") {
			found = true
		}
	}
	if !found {
		t.Fatalf("port metadata missing: %+v", r.Results)
	}
}

func TestChecklistNativePortsStayDistinctInDirectAndProxyModes(t *testing.T) {
	o := checklistTestOptions()
	o.Targets = []string{"192.0.2.1", "192.0.2.1:2540"}
	o.WorkerPorts = nil
	d := checklistTestDeps()
	d.resolve = func(context.Context, string) (string, error) { return "192.0.2.1", nil }
	var endpoints []string
	d.admin = func(_ context.Context, cfg onec.AdminConfig, _ onec.AdminRequest) (onec.AdminResult, error) {
		endpoints = append(endpoints, cfg.Agent)
		return onec.AdminResult{Stats: cleanChecklistAdmin(), Data: []onec.AdminCluster{}}, nil
	}
	r := executeChecklist(context.Background(), o, d, nil)
	joined := strings.Join(endpoints, ",")
	if !strings.Contains(joined, "192.0.2.1:1540") || !strings.Contains(joined, "192.0.2.1:2540") {
		t.Fatalf("ports collapsed: %s summary=%+v results=%+v", joined, r.Summary, r.Results)
	}
	for _, row := range r.Results {
		if row.Check == "target_alias" {
			t.Fatalf("distinct agent ports were treated as an alias: %+v", row)
		}
	}

	o = checklistTestOptions()
	o.Proxy = "socks5://127.0.0.1:1080"
	o.Targets = []string{"lab.test:2540"}
	o.WorkerPorts = nil
	d = checklistTestDeps()
	d.resolve = func(context.Context, string) (string, error) { t.Fatal("local DNS in proxy mode"); return "", nil }
	var proxyAgent string
	d.admin = func(_ context.Context, cfg onec.AdminConfig, _ onec.AdminRequest) (onec.AdminResult, error) {
		proxyAgent = cfg.Agent
		return onec.AdminResult{Stats: cleanChecklistAdmin(), Data: []onec.AdminCluster{}}, nil
	}
	executeChecklist(context.Background(), o, d, nil)
	if proxyAgent != "lab.test:2540" {
		t.Fatalf("proxy agent endpoint=%q, want lab.test:2540", proxyAgent)
	}
}

func TestChecklistMixedNativeAndWebTargets(t *testing.T) {
	o := checklistTestOptions()
	o.Targets = []string{"192.0.2.10:2540", checklistWebURL}
	o.WorkerPorts = nil
	d := checklistTestDeps()
	d.resolve = func(_ context.Context, host string) (string, error) { return "192.0.2.10", nil }
	d.admin = func(_ context.Context, cfg onec.AdminConfig, _ onec.AdminRequest) (onec.AdminResult, error) {
		if cfg.Agent != "192.0.2.10:2540" {
			t.Fatalf("native endpoint changed: %q", cfg.Agent)
		}
		return onec.AdminResult{Stats: cleanChecklistAdmin(), Data: []onec.AdminCluster{}}, nil
	}
	d.webEnum = func(context.Context, webprobe.Config) (webprobe.Report, error) {
		return checklistWebReport(true, 0), nil
	}
	d.webUsers = func(context.Context, webauth.Config) ([]string, error) { return []string{"alice"}, nil }
	d.webLogin = func(context.Context, webauth.Config, webauth.Credentials) checklistWebLogin {
		return checklistWebLogin{
			Attempted: true, LogoutAttempted: true, LogoutConfirmed: true,
			Result: webauth.LoginResult{CredentialsSubmitted: true, Authenticated: true, ApplicationReady: true, SessionPresent: true},
		}
	}
	r := executeChecklist(context.Background(), o, d, nil)
	if r.Summary.Targets != 2 || r.Summary.WebTargets != 1 || r.Summary.Findings != 1 {
		t.Fatalf("summary=%+v", r.Summary)
	}
	seenNative, seenWeb := false, false
	for _, row := range r.Results {
		if row.Target == "192.0.2.10:2540" {
			seenNative = true
		}
		if row.Target == checklistWebURL {
			seenWeb = true
		}
	}
	if !seenNative || !seenWeb {
		t.Fatalf("mixed report lost a target: %+v", r.Results)
	}
}

func TestChecklistWebCLIValidationAndPreview(t *testing.T) {
	d := checklistTestDeps()
	d.resolve = func(context.Context, string) (string, error) {
		t.Fatal("network during validation/preview")
		return "", nil
	}
	for _, args := range [][]string{
		{"--target", "https://example.test/demo/", "--proxy", "socks5://127.0.0.1:1080"},
		{"--target", "https://example.test/demo/", "--auth", "v2"},
		{"--target", "https://example.test/demo/", "--timeout", "4m"},
		{"--target", "http://example.test/demo/"},
		{"--target", "ftp://example.test/demo/"},
		{"--target", "https://example.test/demo/?x=1"},
	} {
		if err := runChecklistWith(args, io.Discard, io.Discard, d); err == nil || commandExitCode(err) != 2 {
			t.Fatalf("args=%v err=%v code=%d", args, err, commandExitCode(err))
		}
	}
	var out bytes.Buffer
	out.Reset()
	if err := runChecklistWith([]string{"http://example.test/demo/", "--allow-http", "--worker-ports", "none"}, &out, io.Discard, d); err != nil {
		t.Fatalf("allowed http web preview failed: %v", err)
	}
	if !strings.Contains(out.String(), "http://example.test/demo/") || !strings.Contains(out.String(), "network_requests_sent") {
		t.Fatalf("preview missing web target: %s", out.String())
	}
	out.Reset()
	if err := runChecklistWith([]string{"https://example.test/demo/", "--worker-ports", "none"}, &out, io.Discard, d); err != nil {
		t.Fatalf("https web preview failed: %v", err)
	}
	path := filepath.Join(t.TempDir(), "report.json")
	out.Reset()
	if err := runChecklistWith([]string{"https://example.test/demo/", "--worker-ports", "none", "--report-file", path}, &out, io.Discard, d); err != nil {
		t.Fatal(err)
	}
	flags := completionFlagSet([]string{"checklist"})
	if flags == nil || flags.Lookup("insecure") == nil || flags.Lookup("allow-http") == nil || flags.Lookup("target") == nil {
		t.Fatal("checklist web flags not connected to help/completion")
	}
}
