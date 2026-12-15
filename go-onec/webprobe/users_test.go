package webprobe

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestUsersReportRedactsBodyMetadata(t *testing.T) {
	for _, tc := range []struct {
		name, mediaType, body string
		status                int
	}{
		{"plain", "text/plain", "PrivacyMarker\r\n", 200},
		{"xml-like name", "text/plain", `<PrivacyMarker xmlns="urn:PrivacyMarker"/>`, 200},
		{"error page", "text/html", `<table><td>Module</td><td>PrivacyMarker</td><td>Handler</td><td>PrivacyMarker</td></table>`, 500},
		{"exception", "application/json", `{"exception":{"creationStack":"PrivacyMarker.dll"}}`, 500},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := Report{}
			x := Result{Request: Request{ID: "users"}, Status: tc.status, ContentType: tc.mediaType, Summary: map[string]any{}}
			analyze(&r, &x, []byte(tc.body))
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
