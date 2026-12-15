package webprobe

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestParseUsersPreservesNamesWithSpaces(t *testing.T) {
	body := []byte("\xef\xbb\xbfAlice Smith\r\nBob  Jones\n\n  Carol  \r\n")
	names, err := ParseUsers(body)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"Alice Smith", "Bob  Jones", "  Carol  "}
	if fmt.Sprint(names) != fmt.Sprint(want) {
		t.Fatalf("names=%q, want %q", names, want)
	}
}

func TestParseUsersRejectsInvalidRecords(t *testing.T) {
	for _, body := range [][]byte{
		[]byte("ok\nbad\x00name\n"),
		[]byte("ok\nbad\tname\n"),
		[]byte{0xff, 0xfe, 0x00},
		bytes.Repeat([]byte("a"), MaxUserListBytes+1),
		bytes.Repeat([]byte("x\n"), MaxUserListNames+1),
	} {
		if _, err := ParseUsers(body); err == nil {
			t.Fatalf("invalid user list was accepted: %q", body[:min(len(body), 40)])
		}
	}
}

func TestAnalyzeUsersReportsCountWithoutNames(t *testing.T) {
	body := []byte("Alice Smith\r\nBob  Jones\r\n")
	report := Report{Findings: []Finding{}}
	x := Result{Request: Request{ID: "users"}, Status: 200, Kind: "text", ContentType: "text/plain; charset=utf-8", Summary: map[string]any{}}
	analyze(&report, &x, body)
	if x.Summary["users_count"] != 2 {
		t.Fatalf("users_count=%v, want 2: %v", x.Summary["users_count"], x.Summary)
	}
	if strings.Contains(fmt.Sprint(x.Summary), "Alice") || strings.Contains(fmt.Sprint(x.Summary), "Jones") {
		t.Fatalf("analysis retained account names: %v", x.Summary)
	}
	found := false
	for _, finding := range report.Findings {
		if finding.Code == "nonempty_users_payload" && strings.Contains(finding.Message, "2 account name") {
			found = true
		}
	}
	if !found {
		t.Fatalf("user-count finding missing: %+v", report.Findings)
	}
}

func TestUsersReportRedactsBodyMetadata(t *testing.T) {
	for _, tc := range []struct {
		name, mediaType, body string
		status                int
		wantEmptySummary      bool
	}{
		{"plain", "text/plain", "PrivacyMarker\r\n", 200, false},
		{"xml-like name", "text/plain", `<PrivacyMarker xmlns="urn:PrivacyMarker"/>`, 200, false},
		{"error page", "text/html", `<table><td>Module</td><td>PrivacyMarker</td><td>Handler</td><td>PrivacyMarker</td></table>`, 500, true},
		{"exception", "application/json", `{"exception":{"reason":123,"creationStack":"PrivacyMarker.dll"}}`, 500, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := Report{}
			x := Result{Request: Request{ID: "users"}, Status: tc.status, ContentType: tc.mediaType, Summary: map[string]any{}}
			analyze(&r, &x, []byte(tc.body))
			if tc.wantEmptySummary && len(x.Summary) != 0 {
				t.Fatalf("error response retained user summary metadata: %v", x.Summary)
			}
			for _, f := range r.Findings {
				if f.Code == "detailed_iis_error" || f.Code == "exception_stack_disclosed" {
					t.Fatalf("unexpected finding for users endpoint: %+v", f)
				}
			}
			r.Results = []Result{x}
			data, err := json.Marshal(r)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(bytes.ToLower(data), []byte("privacymarker")) {
				t.Fatal("users response content reached the serialized report")
			}
		})
	}
}

func TestCompareIgnoresLegacyUserMetadataInBaseline(t *testing.T) {
	plan, err := NewPlan(Config{URL: "https://example.invalid/demo/ru_RU/"})
	if err != nil {
		t.Fatal(err)
	}
	mk := func(status int, kind string, userSummary map[string]any) Report {
		res := make([]Result, len(plan.Requests))
		for i, req := range plan.Requests {
			res[i] = Result{Request: req, Status: 200, Kind: "text"}
			if req.ID == "users" {
				res[i].Status = status
				res[i].Kind = kind
				res[i].Summary = userSummary
			}
		}
		return Report{Plan: plan, Complete: true, Results: res}
	}
	for _, tc := range []struct {
		name      string
		status    int
		kind      string
		cur, base map[string]any
	}{
		{
			name:   "ok with xml metadata",
			status: 200,
			kind:   "xml",
			cur:    map[string]any{"users_observation": "safe observation"},
			base:   map[string]any{"users_observation": "safe observation", "xml_root": "PrivacyMarker", "xml_namespace": "urn:PrivacyMarker"},
		},
		{
			name:   "error with iis and exception metadata",
			status: 500,
			kind:   "html",
			cur:    map[string]any{},
			base:   map[string]any{"iis_details": map[string]any{"module": "PrivacyMarker"}, "exception_reason": float64(123)},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cur := mk(tc.status, tc.kind, tc.cur)
			base := mk(tc.status, tc.kind, tc.base)
			if err := Compare(&cur, base); err != nil {
				t.Fatal(err)
			}
			for _, f := range cur.Findings {
				if f.Code == "baseline_changed" {
					t.Fatalf("legacy redacted user metadata triggered baseline_changed: %+v", cur.Findings)
				}
			}
		})
	}
}

func TestRedactUserMetadataScope(t *testing.T) {
	metadata := map[string]any{"xml_root": "PrivacyMarker", "unrecognized": "PrivacyMarker"}
	other := Result{Request: Request{ID: "manifest"}, Summary: metadata}
	other.RedactUserMetadata()
	if other.Summary["xml_root"] != "PrivacyMarker" {
		t.Fatal("redaction changed an unrelated result")
	}
	users := Result{Request: Request{ID: "users"}, Summary: metadata}
	users.RedactUserMetadata()
	if len(users.Summary) != 0 || other.Summary["xml_root"] != "PrivacyMarker" {
		t.Fatal("redaction must drop unknown metadata without mutating shared input")
	}
}

func TestAnalyzeUsersNonTextPayloadKeepsNoCount(t *testing.T) {
	report := Report{Findings: []Finding{}}
	x := Result{Request: Request{ID: "users"}, Status: 200, Kind: "json", ContentType: "application/json", Summary: map[string]any{}}
	analyze(&report, &x, []byte(`{"users":["a","b"]}`))
	if _, ok := x.Summary["users_count"]; ok {
		t.Fatalf("count retained for a non-text representation: %v", x.Summary)
	}
}
