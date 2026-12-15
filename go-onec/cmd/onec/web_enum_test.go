package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"onec/webprobe"
)

func webEnumUsersReport(t *testing.T) webprobe.Report {
	t.Helper()
	plan, err := webprobe.NewPlan(webprobe.Config{URL: "https://example.invalid/demo/ru_RU/", Timeout: 3 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	var users webprobe.Request
	for _, request := range plan.Requests {
		if request.ID == "users" {
			users = request
		}
	}
	return webprobe.Report{
		Plan:     plan,
		Complete: true,
		Results: []webprobe.Result{{
			Request: users, Status: 200, Kind: "text", ContentType: "text/plain",
			// Simulate metadata retained by an older analyzer.
			Summary: map[string]any{"users_observation": "safe observation", "xml_root": "PrivacyMarker", "xml_namespace": "urn:PrivacyMarker"},
		}},
		Findings: []webprobe.Finding{},
	}
}

func TestWebReportRedactsUserMetadata(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "enum.json")
	enumerate := func(context.Context, webprobe.Config) (webprobe.Report, error) {
		return webEnumUsersReport(t), nil
	}
	var out, diag, text bytes.Buffer
	args := []string{"enum", "--url", "https://example.invalid/demo/ru_RU/", "--execute"}
	if err := runWebWith(args, &text, &diag, enumerate); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text.String(), "safe observation") {
		t.Fatal("text report lost safe observation")
	}
	if err := runWebWith(append(args, "--json", "--report-file", path), &out, &diag, enumerate); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var saved webprobe.Report
	if err := json.Unmarshal(data, &saved); err != nil {
		t.Fatal(err)
	}
	if len(saved.Results) != 1 || saved.Results[0].Summary["users_observation"] != "safe observation" {
		t.Fatalf("saved report lost safe observation: %+v", saved.Results)
	}
	for channel, payload := range map[string][]byte{"file": data, "json": out.Bytes(), "text": text.Bytes(), "diagnostics": diag.Bytes()} {
		if bytes.Contains(bytes.ToLower(payload), []byte("privacymarker")) {
			t.Errorf("%s leaked user metadata", channel)
		}
	}
}

func TestWebEnumTextAndReportFileShowUsersCount(t *testing.T) {
	plan, err := webprobe.NewPlan(webprobe.Config{URL: "https://example.invalid/demo/ru_RU/", Timeout: 3 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	var users webprobe.Request
	for _, request := range plan.Requests {
		if request.ID == "users" {
			users = request
		}
	}
	report := webprobe.Report{
		Plan:     plan,
		Complete: true,
		Results: []webprobe.Result{{
			Request: users, Status: 200, Kind: "text", ContentType: "text/plain",
			Summary: map[string]any{"users_count": 3},
		}},
		Findings: []webprobe.Finding{},
	}
	var text bytes.Buffer
	if err := writeWebReport(&text, report); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text.String(), "users: 3 account name(s) returned anonymously") {
		t.Fatalf("text report lacks users count:\n%s", text.String())
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "enum.json")
	enumerate := func(context.Context, webprobe.Config) (webprobe.Report, error) {
		return report, nil
	}
	var out, diag bytes.Buffer
	args := []string{"enum", "--url", "https://example.invalid/demo/ru_RU/", "--execute", "--json", "--report-file", path}
	if err := runWebWith(args, &out, &diag, enumerate); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var saved webprobe.Report
	if err := json.Unmarshal(data, &saved); err != nil {
		t.Fatal(err)
	}
	if len(saved.Results) != 1 || saved.Results[0].Summary["users_count"] != float64(3) {
		t.Fatalf("saved report lost users count: %+v", saved.Results)
	}
}
