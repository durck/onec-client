package webauth

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestServerExceptionDeepNestingLinearTime(t *testing.T) {
	const depth = 2000
	var b strings.Builder
	for i := 0; i < depth; i++ {
		b.WriteString(`{"clsid":"580392E6-BA49-4280-AC67-FCD6F2180121","inner":`)
	}
	b.WriteString(`{"seanceID":"11111111-1111-4111-8111-111111111111"}`)
	for i := 0; i < depth; i++ {
		b.WriteByte('}')
	}
	payload := []byte(b.String())

	start := time.Now()
	var ex serverException
	if err := json.Unmarshal(payload, &ex); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("deep exception unmarshal took too long: %v", elapsed)
	}
	levels := 0
	for cur := &ex; cur != nil; cur = cur.Inner {
		levels++
	}
	if levels > maxExceptionDepth {
		t.Fatalf("decoded %d levels, want <= %d", levels, maxExceptionDepth)
	}
}

func TestServerExceptionExactSeanceIDCase(t *testing.T) {
	var ex serverException
	raw := []byte(`{"clsid":"580392E6-BA49-4280-AC67-FCD6F2180121","seanceid":"2fa-id","inner":{"seanceID":"11111111-1111-4111-8111-111111111111"}}`)
	if err := json.Unmarshal(raw, &ex); err != nil {
		t.Fatal(err)
	}
	if ex.Session != "" {
		t.Fatalf("lowercase seanceid populated Session: %q", ex.Session)
	}
	if ex.Inner == nil || ex.Inner.Session != "11111111-1111-4111-8111-111111111111" {
		t.Fatalf("inner exact seanceID lost: %+v", ex.Inner)
	}
}

func TestHasBasicChallengeIgnoresQuotedParams(t *testing.T) {
	if hasBasicChallenge(`Digest realm="foo, Basic bar", qop="auth"`) {
		t.Fatal("quoted Basic inside Digest realm matched as Basic challenge")
	}
	if !hasBasicChallenge(`Digest realm="foo, bar", Basic realm="1C"`) {
		t.Fatal("second Basic challenge not recognized")
	}
	if !hasBasicChallenge(`Basic`) {
		t.Fatal("bare Basic challenge not recognized")
	}
}

func TestAcceptApplicationStateBoundaries(t *testing.T) {
	for status := 0; status <= 6; status++ {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			c := &Client{session: "11111111-1111-4111-8111-111111111111"}
			body := []byte(fmt.Sprintf(`{"#application":"1C","response":{"user":"u","config":"demo","passwordRequirementsComplianceStatus":%d}}`, status))
			res, err := c.acceptApplication(response{status: 200, body: body}, LoginResult{CredentialsSubmitted: true})
			wantReady := status != 2 && status != 4 && status != 6
			if !res.Authenticated || res.ApplicationReady != wantReady || c.authenticated != wantReady || res.PasswordStatus != status {
				t.Fatalf("authentication and readiness must remain distinct: res=%+v auth=%v err=%v", res, c.authenticated, err)
			}
			if wantReady {
				if err != nil {
					t.Fatal(err)
				}
			} else {
				var policyErr *Error
				if !errors.As(err, &policyErr) || policyErr.Kind != "password_change_required" {
					t.Fatalf("expected password policy failure, got %v", err)
				}
			}
		})
	}

	c2 := &Client{session: "11111111-1111-4111-8111-111111111111"}
	okBody := []byte(`{"#application":"1C","response":{"user":"u","config":"demo","passwordRequirementsComplianceStatus":0}}`)
	res2, err := c2.acceptApplication(response{status: 200, body: okBody}, LoginResult{CredentialsSubmitted: false, AuthenticationNotRequired: true})
	if err != nil || res2.Authenticated || !res2.AuthenticationNotRequired || !res2.ApplicationReady || !c2.authenticated {
		t.Fatalf("anonymous prelogin state mismatch: res=%+v auth=%v err=%v", res2, c2.authenticated, err)
	}

	var nilClient *Client
	if err := nilClient.Close(); err != nil {
		t.Fatalf("nil Client.Close failed: %v", err)
	}
}

func TestAuthLexerRegexEdgeCases(t *testing.T) {
	lex := &authLexer{source: "if (a) else /abc/g; x++ / y;"}
	for {
		if _, ok := lex.next(); !ok {
			break
		}
	}
	if lex.invalid {
		t.Fatal("valid else-regex and postfix-increment division failed lexer")
	}
	bad := &authLexer{source: "return /abc\\\n/g;"}
	for {
		if _, ok := bad.next(); !ok {
			break
		}
	}
	if !bad.invalid {
		t.Fatal("regex escaping newline was accepted")
	}
}
