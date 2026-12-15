package webauth

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"
)

func TestUsersReadsTextPlainPreloginList(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/demo/ru_RU/e1cib/users" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet {
			t.Errorf("method=%s, want GET", r.Method)
		}
		if accept := r.Header.Get("Accept"); accept != "text/plain" {
			t.Errorf("Accept=%q, want text/plain", accept)
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		io.WriteString(w, "\xef\xbb\xbfAlice Smith\r\nBob  Jones\r\n\r\n")
	}))
	defer srv.Close()
	names, err := Users(context.Background(), Config{URL: srv.URL + "/demo/ru_RU/", Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"Alice Smith", "Bob  Jones"}
	if !reflect.DeepEqual(names, want) {
		t.Fatalf("names=%q, want %q", names, want)
	}
}

func TestUsersRejectsNonTextAndStatus(t *testing.T) {
	cases := []struct {
		name, prefix, contentType string
		status                    int
		kind                      string
	}{
		{"json", "/demo/json/", "application/json", 200, "unexpected_content_type"},
		{"charset", "/demo/charset/", "text/plain; charset=utf-16", 200, "unsupported_charset"},
		{"auth", "/demo/auth/", "", http.StatusUnauthorized, "http_auth_required_or_refused"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.status != 200 {
					w.WriteHeader(tc.status)
					return
				}
				w.Header().Set("Content-Type", tc.contentType)
				io.WriteString(w, "alice\n")
			}))
			defer srv.Close()
			_, err := Users(context.Background(), Config{URL: srv.URL + tc.prefix, Timeout: 5 * time.Second})
			if err == nil {
				t.Fatalf("%s: expected an error", tc.name)
			}
			var webErr *Error
			if !errors.As(err, &webErr) || webErr.Kind != tc.kind {
				t.Fatalf("%s: got %v, want kind %s", tc.name, err, tc.kind)
			}
		})
	}
}

func TestUsersRejectsControlCharacters(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		io.WriteString(w, "alice\nbad\x00name\n")
	}))
	defer srv.Close()
	_, err := Users(context.Background(), Config{URL: srv.URL + "/demo/ru_RU/", Timeout: 5 * time.Second})
	var webErr *Error
	if !errors.As(err, &webErr) || webErr.Kind != "invalid_user_list" {
		t.Fatalf("got %v, want invalid_user_list", err)
	}
}
