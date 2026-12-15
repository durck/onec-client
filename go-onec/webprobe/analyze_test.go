package webprobe

import (
	"reflect"
	"testing"
)

func TestAuthenticationIgnoresQuotedSchemes(t *testing.T) {
	schemes, realm := authentication([]string{`Digest realm="foo, Basic bar", nonce="123"`})
	if !reflect.DeepEqual(schemes, []string{"digest"}) || realm != "" {
		t.Fatalf("quoted Basic spoofed scheme/realm: schemes=%v realm=%q", schemes, realm)
	}
	schemes, realm = authentication([]string{`Digest realm="x", Basic realm="1C-Pub"`})
	if !reflect.DeepEqual(schemes, []string{"basic", "digest"}) || realm != "1C-Pub" {
		t.Fatalf("multi-challenge parse failed: schemes=%v realm=%q", schemes, realm)
	}
	schemes, realm = authentication([]string{`Basic charset="UTF-8", realm="1C-UTF8"`})
	if !reflect.DeepEqual(schemes, []string{"basic"}) || realm != "1C-UTF8" {
		t.Fatalf("Basic charset-before-realm failed: schemes=%v realm=%q", schemes, realm)
	}
}

func TestInspectXMLIgnoresCommentOnlyBody(t *testing.T) {
	r := Result{Summary: map[string]any{}}
	inspectXML(&r, []byte("<!-- comment only -->"))
	if r.Kind == "xml" {
		t.Fatalf("comment-only input classified as xml: %+v", r)
	}
}

func TestAuthMaterialDetectsCredAns4(t *testing.T) {
	if !authMaterial(map[string]any{"response": map[string]any{"credAns4": "proof"}}) {
		t.Fatal("credAns4 was not detected as auth material")
	}
}

func TestCompareDetectsTLSNilTransition(t *testing.T) {
	plan, err := NewPlan(Config{URL: "http://127.0.0.1/demo/"})
	if err != nil {
		t.Fatal(err)
	}
	mk := func(tls *TLSInfo) Report {
		res := make([]Result, len(plan.Requests))
		for i, req := range plan.Requests {
			res[i] = Result{Request: req, Status: 200, Kind: "text"}
		}
		return Report{Plan: plan, Complete: true, Results: res, TLS: tls}
	}
	cur := mk(&TLSInfo{Verified: true})
	base := mk(nil)
	if err := Compare(&cur, base); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range cur.Findings {
		if f.Code == "baseline_tls_changed" {
			found = true
		}
	}
	if !found {
		t.Fatal("TLS nil->non-nil transition did not produce baseline_tls_changed finding")
	}
}
